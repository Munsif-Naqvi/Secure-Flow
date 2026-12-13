import * as vscode from 'vscode';
import { runEngine } from './engine';
import { escapeHtml, formatDate, STYLE } from './resultsView';
import { CompareResult, HistoryError, HistoryList, ScanResult, StoredScan } from './types';

// The "History" list in the SecureFlow side panel (SRS 4.12, HIST-1 and HIST-3).
//
// The history lives in <project>/.secureflow/secureflow.db. The extension
// never opens that file itself: it runs `python engine/main.py --history list
// <folder>` and reads the JSON it prints, the same way it runs a scan. So
// the history always belongs to the folder that is open in VS Code.

// What the history list is showing right now.
export type HistoryState =
	| { kind: 'noFolder' }
	| { kind: 'loading' }
	| { kind: 'list'; list: HistoryList }
	| { kind: 'error'; errorKind: string; message: string };

export class HistoryView implements vscode.WebviewViewProvider {
	public static readonly viewId = 'secureflow.history';

	private view?: vscode.WebviewView;
	private state: HistoryState = { kind: 'loading' };
	// Each load gets a number; only the newest load may change the list, so a
	// slow, older load can never overwrite a newer one.
	private loadNumber = 0;
	// The stored scan shown in the Results view right now, if any; its row is highlighted.
	private openScanId: number | undefined;
	// The scans ticked for "Compare selected", at most two, in the order ticked.
	private picked: number[] = [];
	// Projects where the developer said "Keep" to the 50-scan notice; not asked
	// again for them until VS Code restarts.
	private keptOldScans = new Set<string>();

	constructor(
		private readonly engineMain: string,
		private readonly log: vscode.OutputChannel,
		// Shows a stored scan in the Results view (HIST-4).
		private readonly showInResults: (projectPath: string, scanId: number, result: ScanResult) => void,
		// Shows the comparison of two scans in its editor tab (HIST-6).
		private readonly showComparison: (projectPath: string, comparison: CompareResult) => void,
		// Told which scans were deleted, so Results can leave a deleted scan.
		private readonly onScansDeleted: (scanIds: number[]) => void,
	) {}

	// Called by the Results view: which stored scan it shows (undefined = the latest).
	public markOpen(scanId: number | undefined) {
		if (this.openScanId !== scanId) {
			this.openScanId = scanId;
			this.setState(this.state);
		}
	}

	public resolveWebviewView(webviewView: vscode.WebviewView) {
		this.view = webviewView;
		webviewView.webview.options = { enableScripts: true };
		webviewView.webview.onDidReceiveMessage((message) => this.onMessage(message));
		// The list is read when the view is first opened, not when VS Code starts.
		this.refresh(true);
	}

	// "SecureFlow: Show Scan History": bring the list into view and read it again.
	public async show() {
		await vscode.commands.executeCommand(`${HistoryView.viewId}.focus`);
		await this.refresh(true);
	}

	// Reads the list again. Called after every scan. Does nothing until the
	// view has been opened once (resolveWebviewView then reads it).
	// `historyOpened` is true when the developer opens the history: only then
	// is the notice about scans past the 50-scan limit shown.
	public async refresh(historyOpened = false) {
		if (!this.view) {
			return;
		}
		const folder = vscode.workspace.workspaceFolders?.[0];
		if (!folder) {
			this.setState({ kind: 'noFolder' });
			return;
		}
		const thisLoad = ++this.loadNumber;
		this.setState({ kind: 'loading' });
		const next = await this.readList(folder.uri.fsPath);
		if (thisLoad === this.loadNumber) {
			// Forget ticks on scans that are no longer in the list (deleted).
			if (next.kind === 'list') {
				const ids = next.list.scans.map((scan) => scan.scan_id);
				this.picked = this.picked.filter((id) => ids.includes(id));
			}
			this.setState(next);
			if (historyOpened && next.kind === 'list') {
				// Not awaited: the list stays usable while the notice is open.
				void this.offerToDeleteOldScans(folder.uri.fsPath, next.list);
			}
		}
	}

	private async readList(projectPath: string): Promise<HistoryState> {
		try {
			const output = await this.history<HistoryList>(['list', projectPath]);
			if ('error' in output) {
				return { kind: 'error', errorKind: output.error.kind, message: output.error.message };
			}
			return { kind: 'list', list: output };
		} catch (error) {
			this.log.appendLine(`Scan history could not be read: ${error}`);
			return { kind: 'error', errorKind: 'engine', message: 'SecureFlow could not run its engine. See the SecureFlow output log.' };
		}
	}

	// Runs one `--history` command and returns its JSON (a result or an error).
	// T is the shape the command prints when it works.
	private async history<T>(args: string[]): Promise<T | HistoryError> {
		const run = await runEngine(this.engineMain, ['--history', ...args], this.log);
		return JSON.parse(run.stdout);
	}

	private async onMessage(message: { type: string; scanId?: number }) {
		if (message.type === 'open' && message.scanId !== undefined) {
			await this.openScan(message.scanId);
		} else if (message.type === 'pick' && message.scanId !== undefined) {
			this.pick(message.scanId);
		} else if (message.type === 'compare' && this.picked.length === 2) {
			await this.compare(this.picked[0], this.picked[1]);
		} else if (message.type === 'comparePrevious' && this.state.kind === 'list') {
			// The newest two completed scans: "what changed since last time?"
			const [later, earlier] = comparable(this.state.list.scans);
			if (later && earlier) {
				await this.compare(earlier.scan_id, later.scan_id);
			}
		} else if (message.type === 'delete' && message.scanId !== undefined) {
			await this.deleteOneScan(message.scanId);
		} else if (message.type === 'refresh') {
			await this.refresh();
		} else if (message.type === 'scan') {
			await vscode.commands.executeCommand('secureflow.scanProject');
		} else if (message.type === 'newHistory') {
			await this.startNewHistory();
		}
	}

	// HIST-4: clicking a row reads that scan with `--history show` and shows it in Results.
	private async openScan(scanId: number) {
		const folder = vscode.workspace.workspaceFolders?.[0];
		if (!folder) {
			return;
		}
		const projectPath = folder.uri.fsPath;
		try {
			const output = await this.history<{ scan_id: number; result: ScanResult }>(['show', projectPath, String(scanId)]);
			if ('error' in output) {
				// For example the scan was deleted meanwhile: say so and read the list again.
				vscode.window.showWarningMessage(output.error.message);
				await this.refresh();
				return;
			}
			this.showInResults(projectPath, scanId, output.result);
			await vscode.commands.executeCommand('secureflow.showResults');
		} catch (error) {
			this.log.appendLine(`Stored scan ${scanId} could not be read: ${error}`);
			vscode.window.showErrorMessage('SecureFlow could not open that scan. See the SecureFlow output log.');
		}
	}

	// Ticks or unticks a scan. Ticking a third scan unticks the first one, so
	// at most two are ever ticked.
	private pick(scanId: number) {
		if (this.picked.includes(scanId)) {
			this.picked = this.picked.filter((id) => id !== scanId);
		} else {
			this.picked = [...this.picked, scanId].slice(-2);
		}
		this.setState(this.state);
	}

	// HIST-6: `--history compare` groups the findings as new, still there and
	// gone; the engine works out which of the two scans is the earlier one.
	private async compare(firstId: number, secondId: number) {
		const folder = vscode.workspace.workspaceFolders?.[0];
		if (!folder) {
			return;
		}
		const projectPath = folder.uri.fsPath;
		try {
			const output = await this.history<CompareResult>(['compare', projectPath, String(firstId), String(secondId)]);
			if ('error' in output) {
				vscode.window.showWarningMessage(output.error.message);
				await this.refresh();
				return;
			}
			this.showComparison(projectPath, output);
		} catch (error) {
			this.log.appendLine(`Scans ${firstId} and ${secondId} could not be compared: ${error}`);
			vscode.window.showErrorMessage('SecureFlow could not compare those scans. See the SecureFlow output log.');
		}
	}

	// HIST-9: the Delete button on a row. Asks first; then the engine deletes
	// the scan and everything stored under it.
	private async deleteOneScan(scanId: number) {
		const scan = this.state.kind === 'list' ? this.state.list.scans.find((s) => s.scan_id === scanId) : undefined;
		if (!scan) {
			return;
		}
		const choice = await vscode.window.showWarningMessage(
			`Delete the scan from ${formatDate(scan.started_at)}?`,
			{ modal: true, detail: 'This removes the scan and everything stored under it (routes, findings and log lines). It cannot be undone.' },
			'Delete scan'
		);
		if (choice === 'Delete scan') {
			await this.deleteScans([scanId]);
		}
	}

	// The 50-scan notice (constants.OLD_SCANS_LIMIT in the engine). Shown when
	// the history opens and the project has more stored scans than the limit.
	// Nothing is deleted unless the developer clicks the delete button.
	private async offerToDeleteOldScans(projectPath: string, list: HistoryList) {
		const old = list.old_scans_past_limit;
		if (old.length === 0 || this.keptOldScans.has(projectPath)) {
			return;
		}
		const deleteLabel = `Delete ${old.length} oldest`;
		const choice = await vscode.window.showInformationMessage(
			`${old.length} ${old.length === 1 ? 'scan is' : 'scans are'} older than the newest ${list.old_scans_limit}. Delete ${old.length === 1 ? 'it' : 'them'}?`,
			deleteLabel, 'Keep'
		);
		if (choice === deleteLabel) {
			await this.deleteScans(old);
		} else {
			// "Keep", or the notice was closed: do not ask again this session.
			this.keptOldScans.add(projectPath);
		}
	}

	private async deleteScans(scanIds: number[]) {
		const folder = vscode.workspace.workspaceFolders?.[0];
		if (!folder) {
			return;
		}
		try {
			const output = await this.history<{ deleted: number[] }>(['delete', folder.uri.fsPath, ...scanIds.map(String)]);
			if ('error' in output) {
				vscode.window.showErrorMessage(output.error.message);
			} else {
				this.onScansDeleted(output.deleted);
				vscode.window.showInformationMessage(
					`Deleted ${output.deleted.length} ${output.deleted.length === 1 ? 'scan' : 'scans'} from the history.`);
			}
		} catch (error) {
			this.log.appendLine(`Scans could not be deleted: ${error}`);
			vscode.window.showErrorMessage('SecureFlow could not delete from the history. See the SecureFlow output log.');
		}
		await this.refresh();
	}

	// The "Start a new history" button, shown only when the file is damaged.
	// The engine renames the old file (secureflow.db.damaged) and never deletes it (HIST-11).
	private async startNewHistory() {
		const folder = vscode.workspace.workspaceFolders?.[0];
		if (!folder) {
			return;
		}
		const choice = await vscode.window.showWarningMessage(
			'Start a new scan history?',
			{ modal: true, detail: 'The damaged file is renamed to secureflow.db.damaged and kept, so nothing is deleted. The new history starts empty.' },
			'Start a new history'
		);
		if (choice !== 'Start a new history') {
			return;
		}
		try {
			const output = await this.history<{ renamed_to: string | null }>(['new', folder.uri.fsPath]);
			if ('error' in output) {
				vscode.window.showErrorMessage(output.error.message);
			} else if (output.renamed_to) {
				vscode.window.showInformationMessage(`Started a new scan history. The old file was kept as ${output.renamed_to}.`);
			}
		} catch (error) {
			this.log.appendLine(`Could not start a new history: ${error}`);
			vscode.window.showErrorMessage('SecureFlow could not start a new history. See the SecureFlow output log.');
		}
		await this.refresh();
	}

	private setState(state: HistoryState) {
		this.state = state;
		if (this.view) {
			this.view.webview.html = pageHtml(this.state, this.openScanId, this.picked);
		}
	}
}

export function pageHtml(state: HistoryState, openScanId?: number, picked: number[] = []): string {
	let body: string;
	if (state.kind === 'noFolder') {
		body = `<p class="muted">Open a Flask project folder to see its scan history.</p>`;
	} else if (state.kind === 'loading') {
		body = `<p class="muted">Reading the scan history…</p>`;
	} else if (state.kind === 'error') {
		body = errorHtml(state.errorKind, state.message);
	} else if (state.list.scans.length === 0) {
		body = `
			<p class="muted">No scans stored for this project yet. Every scan is saved here, so you can look back at it later.</p>
			<button class="primary" data-action="scan">Scan Project</button>`;
	} else {
		body = listHtml(state.list, openScanId, picked);
	}

	// A random "nonce" lets only our own script run on the page (a VS Code security rule).
	const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>${STYLE}${HISTORY_STYLE}</style>
</head>
<body>
${body}
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>`;
}

// SRS 4.12 exception flow: "Scan history could not be opened." with "Try again",
// and "Start a new history" when the file is damaged. A locked file, or one
// from a newer SecureFlow, is not damaged, so it is never offered for renaming.
function errorHtml(errorKind: string, message: string): string {
	const newHistory = errorKind === 'damaged'
		? `<button class="secondary" data-action="newHistory">Start a new history</button>`
		: '';
	return `
		<h2>Scan history could not be opened.</h2>
		<p class="muted">${escapeHtml(message.replace(/^Scan history could not be opened: /, ''))}</p>
		<div class="actions">
			<button class="primary" data-action="refresh">Try again</button>
			${newHistory}
		</div>`;
}

// HIST-3: newest first, with date, mode, status and counts.
function listHtml(list: HistoryList, openScanId: number | undefined, picked: number[]): string {
	const count = list.scans.length;
	const rows = list.scans
		.map((scan, position) => rowHtml(scan, position === 0, scan.scan_id === openScanId, picked.includes(scan.scan_id)))
		.join('');
	return `
		<div class="top">
			<span class="muted">${count} ${count === 1 ? 'scan' : 'scans'} stored, newest first</span>
			<button class="link" data-action="refresh" title="Read the history again">Refresh</button>
		</div>
		${compareBarHtml(list.scans, picked)}
		${rows}`;
}

// Only completed scans have results to compare.
function comparable(scans: StoredScan[]): StoredScan[] {
	return scans.filter((scan) => scan.scan_status === 'completed');
}

// SRS 4.12 alternate flow: with only one scan, Compare is disabled and the
// panel says "Run another scan to compare results."
function compareBarHtml(scans: StoredScan[], picked: number[]): string {
	if (comparable(scans).length < 2) {
		return `
		<div class="compare-bar">
			<button class="primary" disabled>Compare</button>
			<span class="muted small">Run another scan to compare results.</span>
		</div>`;
	}
	return `
		<div class="compare-bar">
			<button class="primary" data-action="compare" ${picked.length === 2 ? '' : 'disabled'}>Compare selected (${picked.length} of 2)</button>
			<button class="link" data-action="comparePrevious" title="Compare the newest scan with the one before it">Latest vs previous</button>
		</div>
		<p class="muted small hint">Tick two scans to compare them.</p>`;
}

const MODE_LABEL: Record<string, string> = { code_only: 'Code only', full: 'Full scan' };
const STATUS_LABEL: Record<string, string> = { completed: 'Completed', cancelled: 'Cancelled', failed: 'Failed' };

function rowHtml(scan: StoredScan, newest: boolean, open: boolean, isPicked: boolean): string {
	const statusClass = scan.scan_status === 'completed' ? 'unconfirmed' : 'medium';
	// A failed or cancelled scan has no complete results, so its counts mean nothing.
	const counts = scan.scan_status === 'completed'
		? `${scan.suspects_found} ${scan.suspects_found === 1 ? 'suspect' : 'suspects'} · ${scan.problems_confirmed} confirmed`
		: 'No results';
	return `
		<div class="card scan${open ? ' selected' : ''}" role="button" tabindex="0" data-scan-id="${scan.scan_id}"
			title="Open this scan's results">
			<div class="row">
				${pickBoxHtml(scan, isPicked)}
				<b>${escapeHtml(formatDate(scan.started_at))}</b>
				${newest ? '<span class="badge latest">Latest</span>' : ''}
			</div>
			<div class="row">
				<span class="badge ${statusClass}">${escapeHtml(STATUS_LABEL[scan.scan_status] ?? scan.scan_status)}</span>
				<span class="muted">${escapeHtml(MODE_LABEL[scan.scan_mode] ?? scan.scan_mode)}</span>
			</div>
			<div class="row bottom">
				<span class="muted">${counts}</span>
				<button class="link danger" data-action="delete" data-scan-id="${scan.scan_id}"
					title="Delete this scan from the history" aria-label="Delete the scan from ${escapeHtml(formatDate(scan.started_at))}">Delete</button>
			</div>
		</div>`;
}

// The tick box for "Compare selected". A failed or cancelled scan cannot be ticked.
function pickBoxHtml(scan: StoredScan, isPicked: boolean): string {
	const date = escapeHtml(formatDate(scan.started_at));
	if (scan.scan_status !== 'completed') {
		return `<input type="checkbox" disabled title="Only completed scans can be compared" aria-label="Cannot compare the scan from ${date}">`;
	}
	return `<input type="checkbox" data-action="pick" data-scan-id="${scan.scan_id}" ${isPicked ? 'checked' : ''}
		title="Tick to compare" aria-label="Compare the scan from ${date}">`;
}

const HISTORY_STYLE = `
	.compare-bar { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin: 0 2px 4px; }
	.compare-bar button.primary:disabled { opacity: 0.5; cursor: default; }
	.hint { margin: 0 2px 8px; }
	.scan .row.bottom { justify-content: space-between; margin-bottom: 0; }
	button.link.danger { color: var(--vscode-descriptionForeground); font-size: 0.9em; }
	button.link.danger:hover { color: var(--vscode-errorForeground); }
	.scan input[type="checkbox"] { margin: 0; cursor: pointer; }
	.top { display: flex; justify-content: space-between; align-items: center; margin: 0 2px 8px; }
	.scan { cursor: pointer; }
	.scan:hover { background: var(--vscode-list-hoverBackground); }
	.scan:focus-visible { outline: 1px solid var(--vscode-focusBorder); }
	.scan.selected { border-color: var(--vscode-focusBorder); }
	.scan .row { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
	.badge.latest { color: var(--vscode-textLink-foreground); }
	.actions { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 10px; }
	.actions button.secondary { margin-top: 0; }
	button.link { border: none; background: none; padding: 0; cursor: pointer; font: inherit;
		color: var(--vscode-textLink-foreground); }
	button.link:hover { text-decoration: underline; }
`;

// Runs inside the panel: each button sends its data-action to the extension,
// and clicking a scan row (or Enter on it) asks to open that scan.
const SCRIPT = `
	const vscode = acquireVsCodeApi();
	document.addEventListener('click', (event) => {
		const button = event.target.closest('[data-action]');
		if (button) {
			vscode.postMessage({ type: button.dataset.action, scanId: Number(button.dataset.scanId) });
			return;
		}
		if (event.target.closest('input')) {
			return; // a disabled tick box: do not open the scan
		}
		const row = event.target.closest('.scan');
		if (row) {
			vscode.postMessage({ type: 'open', scanId: Number(row.dataset.scanId) });
		}
	});
	document.addEventListener('keydown', (event) => {
		const row = event.target.closest && event.target.closest('.scan');
		if (row && event.key === 'Enter' && event.target.tagName !== 'INPUT' && event.target.tagName !== 'BUTTON') {
			vscode.postMessage({ type: 'open', scanId: Number(row.dataset.scanId) });
		}
	});
`;
