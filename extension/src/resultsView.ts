import * as vscode from 'vscode';
import * as path from 'path';
import { Finding, ScanResult } from './types';
import { LastScan, MARK_PUBLIC_COMMAND, canMark } from './markPublic';
import { SUGGEST_FIX_COMMAND } from './fixSuggestion';
import { EXPORT_REPORT_COMMAND, ScanOnScreen } from './reportExport';

// What the side panel is showing right now.
// A 'results' state with storedScanId shows an older scan read from the scan
// history (HIST-4); without it, it is the scan that just ran.
export type ViewState =
	| { kind: 'noScan' }
	| { kind: 'scanning'; folderName: string }
	| { kind: 'results'; projectPath: string; result: ScanResult; storedScanId?: number };

// The results list in the SecureFlow side panel

export class ResultsView implements vscode.WebviewViewProvider {
	public static readonly viewId = 'secureflow.results';

	private view?: vscode.WebviewView;
	private state: ViewState = { kind: 'noScan' };
	// The latest scan's results, kept while an older scan is shown, so
	// "Back to latest" can bring them back without scanning again.
	private latest: ViewState = { kind: 'noScan' };

	constructor(
		private readonly lastScan: () => LastScan | undefined,
		// Told which stored scan is on screen (undefined = the latest), so the
		// History list can highlight that row.
		private readonly onStoredScanShown: (scanId: number | undefined) => void = () => {},
	) {}

	// The finished scan on screen, for "Export report" (undefined while
	// there is nothing to export: no scan yet, scanning, or a failed scan).
	public scanOnScreen(): ScanOnScreen | undefined {
		if (this.state.kind !== 'results' || this.state.result.scan.scan_status !== 'completed') {
			return undefined;
		}
		return { projectPath: this.state.projectPath, result: this.state.result, storedScanId: this.state.storedScanId };
	}

	public resolveWebviewView(webviewView: vscode.WebviewView) {
		this.view = webviewView;
		webviewView.webview.options = { enableScripts: true };
		webviewView.webview.onDidReceiveMessage((message) => this.onMessage(message));
		this.render();
	}

	public showScanning(folderName: string) {
		this.state = { kind: 'scanning', folderName };
		this.onStoredScanShown(undefined);
		this.render();
	}

	public showResults(projectPath: string, result: ScanResult) {
		this.state = { kind: 'results', projectPath, result };
		this.latest = this.state;
		this.onStoredScanShown(undefined);
		this.render();
	}

	// HIST-4: shows a scan from the history. Only the list changes: the
	// underlines in the code, the status bar and "Mark as public" stay on the
	// latest scan, because the code may have changed since this older scan.
	public showStoredScan(projectPath: string, scanId: number, result: ScanResult) {
		this.state = { kind: 'results', projectPath, result, storedScanId: scanId };
		this.onStoredScanShown(scanId);
		this.render();
	}

	// If the stored scan on screen was just deleted from the history, go back to the latest.
	public leaveDeletedScans(scanIds: number[]) {
		if (this.state.kind === 'results' && this.state.storedScanId !== undefined
			&& scanIds.includes(this.state.storedScanId)) {
			this.showLatest();
		}
	}

	public showLatest() {
		this.state = this.latest;
		this.onStoredScanShown(undefined);
		this.render();
	}

	// Brings the side panel into view (used by "Show Results" and the status bar).
	public async reveal() {
		await vscode.commands.executeCommand(`${ResultsView.viewId}.focus`);
	}

	private async onMessage(message: { type: string; index?: number }) {
		if (message.type === 'scan') {
			await vscode.commands.executeCommand('secureflow.scanProject');
		} else if (message.type === 'export') {
			await vscode.commands.executeCommand(EXPORT_REPORT_COMMAND);
		} else if (message.type === 'latest') {
			this.showLatest();
		} else if (message.type === 'markPublic' && this.state.kind === 'results'
			&& this.state.storedScanId === undefined && message.index !== undefined) {
			const finding = this.state.result.findings[message.index];
			if (finding && this.lastScan()) {
				await vscode.commands.executeCommand(MARK_PUBLIC_COMMAND, finding);
			}
		} else if (message.type === 'suggestFix' && this.state.kind === 'results'
			&& this.state.storedScanId === undefined && message.index !== undefined) {
			const finding = this.state.result.findings[message.index];
			if (finding && this.lastScan()) {
				await vscode.commands.executeCommand(SUGGEST_FIX_COMMAND, finding);
			}
		} else if (message.type === 'open' && this.state.kind === 'results' && message.index !== undefined) {
			const finding = this.state.result.findings[message.index];
			if (finding) {
				await openAtLine(this.state.projectPath, finding);
			}
		}
	}

	private render() {
		// RPT-7: the "Export Report" command is enabled only while a finished scan is shown.
		void vscode.commands.executeCommand('setContext', 'secureflow.hasResults', this.scanOnScreen() !== undefined);
		if (this.view) {
			this.view.webview.html = pageHtml(this.state);
		}
	}
}

// The kinds of problems the engine reports, with the group heading and the
// one-line title shown on each card.
export const PROBLEM_TYPES: Record<string, { group: string; title: string }> = {
	missing_login: { group: 'Missing login checks', title: 'No login check found' },
	missing_role_check: { group: 'Missing role checks', title: 'Logged in, but no admin or role check found' },
	missing_ownership_check: { group: 'Missing ownership checks', title: 'Logged in, but no check that the record belongs to the visitor' },
	sql_injection: { group: 'SQL injection', title: 'Visitor value joined into an SQL query' },
	command_injection: { group: 'Command injection', title: 'Visitor value used in a system command' },
	path_traversal: { group: 'Path traversal', title: 'Visitor value used as a file path' },
	template_injection: { group: 'Template injection', title: 'Visitor value used as a template' },
	hardcoded_secret: { group: 'Secrets written in the code', title: 'A secret value is written in the code' },
	env_file_not_ignored: { group: 'Secret files not ignored by git', title: 'A .env file that .gitignore does not list' },
};

// Opens the finding's file with the cursor on its line.
export async function openAtLine(projectPath: string, finding: Finding) {
	const uri = vscode.Uri.file(path.join(projectPath, finding.file_path));
	const line = finding.line_number - 1; // the engine counts lines from 1, VS Code from 0
	const position = new vscode.Position(line, 0);
	await vscode.window.showTextDocument(uri, {
		selection: new vscode.Range(position, position),
		preserveFocus: false,
	});
}

// Text from the scanned project (paths, explanations) goes into the HTML,
// so characters like < and & must be escaped or the page would break.
export function escapeHtml(text: string): string {
	return text
		.replace(/&/g, '&amp;')
		.replace(/</g, '&lt;')
		.replace(/>/g, '&gt;')
		.replace(/"/g, '&quot;');
}

// "13 Dec 2026, 10:41", in the developer's own time zone. The engine stores UTC.
export function formatDate(isoText: string): string {
	const date = new Date(isoText);
	if (isNaN(date.getTime())) {
		return isoText;
	}
	return date.toLocaleString(undefined, {
		day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit',
	});
}

export function pageHtml(state: ViewState): string {
	let body: string;
	if (state.kind === 'noScan') {
		body = `
			<p class="muted">No scan yet. SecureFlow reads your Flask code and lists routes that have no login check.</p>
			<button class="primary" data-action="scan">Scan Project</button>
			<button class="secondary" disabled title="Run a scan first.">Export report</button>`;
	} else if (state.kind === 'scanning') {
		body = `
			<h2>Scanning ${escapeHtml(state.folderName)}</h2>
			<p class="muted">Reading the code. Nothing is run and nothing leaves this computer.</p>`;
	} else if (state.storedScanId !== undefined) {
		body = storedBannerHtml(state.result) + resultsHtml(state.result, false);
	} else {
		body = resultsHtml(state.result, true);
	}

	// A random "nonce" lets only our own script run on the page (a VS Code security rule).
	const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>${STYLE}</style>
</head>
<body>
${body}
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>`;
}

// The banner above an older scan from the history: which scan it is, and a
// way back to the latest results.
function storedBannerHtml(result: ScanResult): string {
	return `
		<div class="card banner">
			<div><b>Stored scan from ${escapeHtml(formatDate(result.scan.started_at))}</b></div>
			<p class="muted small">The code may have changed since this scan, so line numbers can be off.
				The underlines in your code still show the latest scan.</p>
			<button class="secondary" data-action="latest">Back to latest</button>
		</div>`;
}

// `canMarkHere` is false for an older scan: marking a route public changes the
// code as it is now, so it is offered only on the latest scan.
function resultsHtml(result: ScanResult, canMarkHere: boolean): string {
	if (result.scan.scan_status === 'failed') {
		// A failed scan (shown from the history) has no results to list.
		return `
		<div class="card summary">
			<div class="headline">This scan failed</div>
			<p class="muted">${escapeHtml(result.scan.error_message ?? 'The scan stopped with an error.')}</p>
			<p class="muted">Nothing was found, because the scan did not finish.</p>
		</div>
		<div class="footer"><button class="primary" data-action="scan">Scan again</button></div>`;
	}
	const count = result.findings.length;

	const summary = `
		<div class="card summary">
			<div class="headline"><span class="big">${count}</span> ${count === 1 ? 'suspect' : 'suspects'} found</div>
			<p class="muted">Unconfirmed: found by reading the code, not tested live.</p>
			<div class="stats">
				<div><b>${result.routes.length}</b><span>Routes</span></div>
				<div><b>${result.summary.suspects_found}</b><span>Suspects</span></div>
				<div><b>${result.scan.files_scanned}</b><span>Files</span></div>
			</div>
			<!-- "Export report" saves this scan as an HTML or JSON file (SRS 4.10).
			     It sits at the top so it is in view however long the list is. -->
			<div class="actions">
				<button class="primary" data-action="export" title="Save these results as an HTML or JSON report in .secureflow/reports">Export report</button>
				<button class="secondary" data-action="scan">Scan again</button>
			</div>
		</div>`;

	let list: string;
	if (count === 0) {
		list = `<p class="muted">No suspects found. This does not prove the app is safe.</p>`;
	} else {
		// Each card is identified by its position in the list, not by
		// finding_match_key: routes with the same path in the same file
		// (for example PUT and DELETE on /item/<id>) share one match key.
		// One group per kind of problem, in the order of PROBLEM_TYPES.
		list = '';
		for (const [problemType, text] of Object.entries(PROBLEM_TYPES)) {
			const cards = result.findings
				.map((finding, index) => (finding.problem_type === problemType ? cardHtml(result, finding, index, canMarkHere) : ''))
				.join('');
			const groupCount = result.findings.filter((finding) => finding.problem_type === problemType).length;
			if (groupCount > 0) {
				list += `
			<div class="group"><span>${text.group}</span><span class="muted">${groupCount}</span></div>
			${cards}`;
			}
		}
	}

	return `${summary}${list}`;
}

function cardHtml(result: ScanResult, finding: Finding, index: number, canMarkHere: boolean): string {
	// Findings do not carry HTTP methods, so take them from the matching route.
	// A finding with an empty url_path (exposed secrets) belongs to no route.
	const hasRoute = finding.url_path !== '';
	const route = hasRoute
		? result.routes.find((r) => r.file_path === finding.file_path && r.line_number === finding.line_number)
		: undefined;
	const methods = route ? route.http_methods.join(', ') + ' ' : '';
	// With no route, the headline is the file and the second line gives only the line number.
	const headline = hasRoute ? methods + finding.url_path : finding.file_path;
	const location = hasRoute ? `${finding.file_path}, line ${finding.line_number}` : `line ${finding.line_number}`;
	const severityClass = finding.severity === 'High' ? 'high' : 'medium';
	// "Mark as public" adds "# secureflow: public" above the route (see markPublic.ts).
	// It sits outside the collapsible details, so it is visible on every
	// missing-login card without selecting the card first. (Inside the details
	// it vanished after each scan, because a new scan redraws the list with no
	// card selected.)
	const markable = canMarkHere && canMark(finding);
	// "Suggest fix" shows a rule-based fix as a preview (see fixSuggestion.ts).
	// Like marking, it only works on the latest scan of the open folder.
	const fixButton = canMarkHere
		? `<button class="secondary" data-action="suggestFix" data-index="${index}" title="Shows the change first; nothing is written until you click Apply fix">Suggest fix</button>`
		: '';
	const markButton = canMarkHere
		? `<div class="mark">
				${fixButton}
				${markable ? `<button class="secondary" data-action="markPublic" data-index="${index}" title="Adds # secureflow: public above this route and scans again">Mark as public</button>
				<span class="muted small">Only if this route is meant for everyone.</span>` : ''}
			</div>`
		: '';

	return `
		<div class="card finding" role="button" tabindex="0" data-index="${index}" title="Open ${escapeHtml(finding.file_path)}, line ${finding.line_number}">
			<div class="row">
				<span class="badge ${severityClass}">${escapeHtml(finding.severity)}</span>
				<code>${escapeHtml(headline)}</code>
			</div>
			<div class="muted">${escapeHtml(location)} · ${PROBLEM_TYPES[finding.problem_type]?.title ?? 'Possible problem'}</div>
			${markButton}
			<div class="details">
				<span class="badge unconfirmed">Unconfirmed</span>
				<p>${escapeHtml(finding.explanation)}</p>
				<p class="muted">Unconfirmed means SecureFlow found this by reading the code. It has not been tested on a running copy of the app.</p>
				${markable ? '<p class="muted small">A wrong mark hides a real problem.</p>' : ''}
			</div>
		</div>`;
}

// Colours come from the user's VS Code theme, so the panel matches light and dark themes.
export const STYLE = `
	body { font-family: var(--vscode-font-family); font-size: var(--vscode-font-size); color: var(--vscode-foreground); padding: 8px 4px; }
	h2 { font-size: 1.15em; margin: 4px 0; }
	p { margin: 6px 0; line-height: 1.4; }
	code { font-family: var(--vscode-editor-font-family); }
	.muted { color: var(--vscode-descriptionForeground); }
	.card { display: block; width: 100%; box-sizing: border-box; text-align: left; margin: 0 0 8px; padding: 10px 12px;
		border: 1px solid var(--vscode-panel-border, transparent); border-radius: 6px;
		background: var(--vscode-sideBar-background); color: inherit; font: inherit; }
	.summary .headline { font-size: 1.1em; font-weight: 600; }
	.summary .big { font-size: 1.8em; margin-right: 4px; color: var(--vscode-editorWarning-foreground); }
	.stats { display: flex; gap: 20px; margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--vscode-panel-border, transparent); }
	.stats div { display: flex; flex-direction: column; }
	.stats b { font-size: 1.2em; }
	.stats span { color: var(--vscode-descriptionForeground); font-size: 0.9em; }
	.group { display: flex; justify-content: space-between; font-weight: 600; margin: 14px 2px 6px; }
	.finding { cursor: pointer; }
	.finding:focus-visible { outline: 1px solid var(--vscode-focusBorder); }
	.finding:hover { background: var(--vscode-list-hoverBackground); }
	.finding.selected { border-color: var(--vscode-focusBorder); }
	.finding .row { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
	.finding .details { display: none; margin-top: 8px; }
	.finding.selected .details { display: block; }
	.badge { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 0.85em; font-weight: 600; border: 1px solid currentColor; }
	.badge.high { color: var(--vscode-editorError-foreground); }
	.badge.medium { color: var(--vscode-editorWarning-foreground); }
	.badge.unconfirmed { color: var(--vscode-descriptionForeground); }
	button.primary { padding: 6px 14px; border: none; border-radius: 2px; cursor: pointer; font: inherit;
		background: var(--vscode-button-background); color: var(--vscode-button-foreground); }
	button.primary:hover { background: var(--vscode-button-hoverBackground); }
	button.secondary { margin-top: 6px; padding: 4px 10px; border: none; border-radius: 2px; cursor: pointer; font: inherit;
		background: var(--vscode-button-secondaryBackground); color: var(--vscode-button-secondaryForeground); }
	button.secondary:hover { background: var(--vscode-button-secondaryHoverBackground); }
	.small { font-size: 0.9em; }
	.mark { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
	.footer { margin-top: 12px; }
	.actions { display: flex; gap: 8px; margin-top: 12px; }
	.actions button.secondary { margin-top: 0; padding: 6px 14px; }
	button:disabled { opacity: 0.5; cursor: default; }
	.banner { border-color: var(--vscode-textLink-foreground); }
	.banner button.secondary { margin-top: 2px; }
`;

// Runs inside the panel. Clicking a finding selects it (showing its
// explanation) and asks the extension to open the code at that line.
// Pressing Enter on a focused finding does the same as clicking it.
const SCRIPT = `
	const vscode = acquireVsCodeApi();
	function select(card) {
		document.querySelectorAll('.finding.selected').forEach((c) => c.classList.remove('selected'));
		card.classList.add('selected');
		vscode.postMessage({ type: 'open', index: Number(card.dataset.index) });
	}
	document.addEventListener('click', (event) => {
		if (event.target.closest('[data-action="scan"]')) {
			vscode.postMessage({ type: 'scan' });
			return;
		}
		if (event.target.closest('[data-action="export"]')) {
			vscode.postMessage({ type: 'export' });
			return;
		}
		if (event.target.closest('[data-action="latest"]')) {
			vscode.postMessage({ type: 'latest' });
			return;
		}
		const fix = event.target.closest('[data-action="suggestFix"]');
		if (fix) {
			vscode.postMessage({ type: 'suggestFix', index: Number(fix.dataset.index) });
			return;
		}
		const mark = event.target.closest('[data-action="markPublic"]');
		if (mark) {
			vscode.postMessage({ type: 'markPublic', index: Number(mark.dataset.index) });
			return;
		}
		const card = event.target.closest('.finding');
		if (card) {
			select(card);
		}
	});
	document.addEventListener('keydown', (event) => {
		const card = event.target.closest && event.target.closest('.finding');
		if (card && event.key === 'Enter') {
			select(card);
		}
	});
`;
