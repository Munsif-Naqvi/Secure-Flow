import * as vscode from 'vscode';
import { escapeHtml, formatDate, openAtLine, PROBLEM_TYPES, STYLE } from './resultsView';
import { CompareResult, Finding } from './types';

// The comparison of two stored scans (SRS 4.12, HIST-6 and HIST-8).
//
// It opens in an editor tab, not the side panel, because three groups of
// findings need more room. There is only ever one comparison tab: comparing
// again replaces its content.

export class CompareView {
	private panel?: vscode.WebviewPanel;
	private shown?: { projectPath: string; comparison: CompareResult };

	public show(projectPath: string, comparison: CompareResult) {
		this.shown = { projectPath, comparison };
		if (!this.panel) {
			this.panel = vscode.window.createWebviewPanel(
				'secureflow.compare', 'SecureFlow: Compare scans', vscode.ViewColumn.Active,
				{ enableScripts: true }
			);
			this.panel.onDidDispose(() => {
				this.panel = undefined;
				this.shown = undefined;
			});
			this.panel.webview.onDidReceiveMessage((message) => this.onMessage(message));
		}
		this.panel.webview.html = compareHtml(comparison);
		this.panel.reveal();
	}

	// Clicking a finding opens its file at its line.
	private async onMessage(message: { type: string; group?: Group; index?: number }) {
		if (message.type !== 'open' || !this.shown || !message.group || message.index === undefined) {
			return;
		}
		const finding = this.shown.comparison[message.group]?.[message.index];
		if (finding) {
			await openAtLine(this.shown.projectPath, finding);
		}
	}
}

type Group = 'new' | 'still_there' | 'gone';

// The three groups, in the order of the SRS, with what each one means.
const GROUPS: { key: Group; title: string; meaning: string }[] = [
	{ key: 'new', title: 'New', meaning: 'Found only in the later scan.' },
	{ key: 'still_there', title: 'Still there', meaning: 'Found in both scans.' },
	{ key: 'gone', title: 'Gone', meaning: 'Found only in the earlier scan. SecureFlow no longer finds it in the code; this was not tested live. Its line is from the earlier scan.' },
];

export function compareHtml(comparison: CompareResult): string {
	// HIST-8: a code-only scan only has Unconfirmed findings, so comparing it
	// with a full scan can show differences that come from the mode, not the code.
	const modeWarning = comparison.modes_differ
		? `<div class="card warning">These scans used different modes (code only and full scan).
			Code-only findings are Unconfirmed, so some differences may come from the mode, not from your code.</div>`
		: '';

	const counts = GROUPS.map((group) =>
		`<div><b>${comparison[group.key].length}</b><span>${group.title}</span></div>`).join('');

	const groups = GROUPS.map((group) => {
		const findings = comparison[group.key];
		const items = findings.length
			? findings.map((finding, index) => itemHtml(finding, group.key, index)).join('')
			: '<p class="muted small">None.</p>';
		return `
			<section class="${group.key}">
				<div class="group"><span>${group.title}</span><span class="muted">${findings.length}</span></div>
				<p class="muted small">${group.meaning}</p>
				${items}
			</section>`;
	}).join('');

	const nonce = Math.random().toString(36).slice(2) + Date.now().toString(36);
	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<style>${STYLE}${COMPARE_STYLE}</style>
</head>
<body>
<h2>Compare scans</h2>
<p class="muted">Earlier: <b>${escapeHtml(formatDate(comparison.earlier.started_at))}</b>
	· Later: <b>${escapeHtml(formatDate(comparison.later.started_at))}</b></p>
${modeWarning}
<div class="card summary"><div class="stats">${counts}</div></div>
<div class="columns">${groups}</div>
<p class="muted small">Findings are matched by their finding key: the same route path, problem type and file.</p>
<script nonce="${nonce}">${SCRIPT}</script>
</body>
</html>`;
}

function itemHtml(finding: Finding, group: Group, index: number): string {
	// An exposed secret finding has an empty url_path: show its file instead.
	const severityClass = finding.severity === 'High' ? 'high' : 'medium';
	return `
		<div class="card finding" role="button" tabindex="0" data-group="${group}" data-index="${index}"
			title="Open ${escapeHtml(finding.file_path)}, line ${finding.line_number}">
			<div class="row">
				<span class="badge ${severityClass}">${escapeHtml(finding.severity)}</span>
				<code>${escapeHtml(finding.url_path !== '' ? finding.url_path : finding.file_path)}</code>
			</div>
			<div class="muted">${escapeHtml(finding.file_path)}, line ${finding.line_number} · ${PROBLEM_TYPES[finding.problem_type]?.title ?? 'Possible problem'}</div>
		</div>`;
}

const COMPARE_STYLE = `
	body { max-width: 1100px; padding: 12px 20px; }
	.summary .stats { border-top: none; margin-top: 0; padding-top: 0; }
	.warning { border-color: var(--vscode-editorWarning-foreground); }
	.columns { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; }
	section .group { margin-top: 6px; }
	section.new .group span:first-child { color: var(--vscode-editorError-foreground); }
	section.gone .group span:first-child { color: var(--vscode-testing-iconPassed, #73c991); }
`;

// Clicking a finding (or Enter on it) asks the extension to open its code.
const SCRIPT = `
	const vscode = acquireVsCodeApi();
	function open(card) {
		vscode.postMessage({ type: 'open', group: card.dataset.group, index: Number(card.dataset.index) });
	}
	document.addEventListener('click', (event) => {
		const card = event.target.closest('.finding');
		if (card) { open(card); }
	});
	document.addEventListener('keydown', (event) => {
		const card = event.target.closest && event.target.closest('.finding');
		if (card && event.key === 'Enter') { open(card); }
	});
`;
