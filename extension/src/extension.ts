import * as vscode from 'vscode';
import * as path from 'path';
import { ResultsView } from './resultsView';
import { HistoryView } from './historyView';
import { CompareView } from './compareView';
import { findEngine, runEngine } from './engine';
import { LastScan, MARK_PUBLIC_COMMAND, MarkPublicActions, markPublic } from './markPublic';
import { FixPreviewContent, PREVIEW_SCHEME, SUGGEST_FIX_COMMAND, suggestFix } from './fixSuggestion';
import { EXPORT_REPORT_COMMAND, exportReport } from './reportExport';
import { Finding, ScanResult } from './types';

let diagnostics: vscode.DiagnosticCollection;
let log: vscode.OutputChannel;
let statusBar: vscode.StatusBarItem;
let resultsView: ResultsView;
let historyView: HistoryView;
let lastScan: LastScan | undefined; // what the last successful scan found

export function activate(context: vscode.ExtensionContext) {
	diagnostics = vscode.languages.createDiagnosticCollection('SecureFlow');
	log = vscode.window.createOutputChannel('SecureFlow');

	// The status bar item stays hidden until the first scan. Clicking it opens the results.
	statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
	statusBar.command = 'secureflow.showResults';

	resultsView = new ResultsView(() => lastScan, (scanId) => historyView.markOpen(scanId));
	const compareView = new CompareView();
	// The right-hand side of a fix preview (fixSuggestion.ts).
	const fixPreviews = new FixPreviewContent();
	historyView = new HistoryView(findEngine(context), log,
		(projectPath, scanId, result) => resultsView.showStoredScan(projectPath, scanId, result),
		(projectPath, comparison) => compareView.show(projectPath, comparison),
		(scanIds) => resultsView.leaveDeletedScans(scanIds));

	context.subscriptions.push(
		diagnostics,
		log,
		statusBar,
		vscode.window.registerWebviewViewProvider(ResultsView.viewId, resultsView),
		vscode.window.registerWebviewViewProvider(HistoryView.viewId, historyView),
		vscode.commands.registerCommand('secureflow.scanProject', () => scanProject(context)),
		vscode.commands.registerCommand('secureflow.showResults', () => resultsView.reveal()),
		// SRS 4.12, HIST-1: the history of the open project, newest scan first.
		vscode.commands.registerCommand('secureflow.showHistory', () => historyView.show()),
		// "Mark this route as public": from the lightbulb on an underline, or the results view.
		vscode.commands.registerCommand(MARK_PUBLIC_COMMAND, (finding: Finding) => markAndRescan(context, finding)),
		// "Suggest a fix" (SRS 4.9): preview a rule-based fix, apply it only on "Apply fix".
		vscode.workspace.registerTextDocumentContentProvider(PREVIEW_SCHEME, fixPreviews),
		// "Export report" (SRS 4.10): the scan on screen as an HTML or JSON file.
		vscode.commands.registerCommand(EXPORT_REPORT_COMMAND,
			() => exportReport(findEngine(context), log, resultsView.scanOnScreen())),
		vscode.commands.registerCommand(SUGGEST_FIX_COMMAND, (finding: Finding) => fixAndRescan(context, finding, fixPreviews)),
		vscode.languages.registerCodeActionsProvider(
			{ language: 'python', scheme: 'file' },
			new MarkPublicActions(() => lastScan),
			{ providedCodeActionKinds: MarkPublicActions.kinds }
		)
	);
}

async function scanProject(context: vscode.ExtensionContext) {
	const folder = vscode.workspace.workspaceFolders?.[0];
	if (!folder) {
		vscode.window.showInformationMessage('Open a Flask project folder first.');
		return;
	}

	diagnostics.clear();
	lastScan = undefined;
	const startedAt = Date.now();
	statusBar.text = '$(sync~spin) SecureFlow: scanning';
	statusBar.show();
	resultsView.showScanning(folder.name);

	const engineMain = findEngine(context);
	const projectPath = folder.uri.fsPath;

	let result: ScanResult;
	try {
		const output = await vscode.window.withProgress(
			{ location: vscode.ProgressLocation.Notification, title: `Scanning ${folder.name}` },
			// --save-history also stores the scan in <folder>/.secureflow/secureflow.db
			// (scan history, SRS 4.12). If it cannot be saved, the engine says why on
			// stderr (shown in the output log) and the scan still works.
			() => runEngine(engineMain, ['--save-history', projectPath], log)
		);
		if (output.exitCode !== 0) {
			throw new Error(`The engine stopped with exit code ${output.exitCode}.`);
		}
		result = JSON.parse(output.stdout);
		if (!result.schema_version || !Array.isArray(result.findings) || !result.summary) {
			throw new Error('Engine output is missing schema_version, findings or summary.');
		}
	} catch (error) {
		log.appendLine(`Scan failed: ${error}`);
		historyView.refresh(); // failed scans are stored in the history too (HIST-2)
		statusBar.text = '$(warning) SecureFlow: scan failed';
		const choice = await vscode.window.showErrorMessage(
			'SecureFlow could not read the scan result. Your files were not changed.',
			'Open log'
		);
		if (choice === 'Open log') {
			log.show();
		}
		return;
	}

	lastScan = {
		projectPath,
		startedAt,
		findings: result.findings,
		fileOf: (finding) => path.join(projectPath, finding.file_path),
	};
	showFindings(projectPath, result.findings);
	updateStatusBar(result.findings.length);
	resultsView.showResults(projectPath, result);
	historyView.refresh(); // the new scan is now the newest row of the history
	await resultsView.reveal();
}

// Writes "# secureflow: public" above the finding's route, then scans again
// so the route leaves the list.
async function markAndRescan(context: vscode.ExtensionContext, finding: Finding) {
	if (!lastScan) {
		vscode.window.showInformationMessage('Run SecureFlow: Scan Project first.');
		return;
	}
	if (await markPublic(lastScan, finding)) {
		await scanProject(context);
		vscode.window.showInformationMessage(
			`Marked ${finding.url_path} as public. A wrong mark hides a real problem: delete the comment to undo it.`
		);
	}
}

// Shows the fix for one finding; if the developer applies it, scans again so
// the suspect leaves the list.
async function fixAndRescan(context: vscode.ExtensionContext, finding: Finding, previews: FixPreviewContent) {
	if (!lastScan) {
		vscode.window.showInformationMessage('Run SecureFlow: Scan Project first.');
		return;
	}
	if (await suggestFix(findEngine(context), log, lastScan, finding, previews)) {
		await scanProject(context);
		vscode.window.showInformationMessage(
			`Fix applied to ${finding.file_path}. Ctrl+Z in that file undoes it. It was checked by a new scan, not tested live.`
		);
	}
}

// Turns each finding into an underline (a "diagnostic") on its file and line.
function showFindings(projectPath: string, findings: Finding[]) {
	const byFile = new Map<string, vscode.Diagnostic[]>();

	for (const finding of findings) {
		// The engine counts lines from 1, VS Code counts from 0.
		const line = finding.line_number - 1;
		// Underline the whole line: VS Code trims the end to the real line length.
		const range = new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER);
		const severity = finding.severity === 'High'
			? vscode.DiagnosticSeverity.Error
			: vscode.DiagnosticSeverity.Warning;

		const diagnostic = new vscode.Diagnostic(range, finding.explanation, severity);
		diagnostic.source = 'SecureFlow';
		// Shown next to the source in the hover and the Problems panel: "SecureFlow(Unconfirmed)".
		diagnostic.code = 'Unconfirmed';

		const filePath = path.join(projectPath, finding.file_path);
		byFile.set(filePath, [...(byFile.get(filePath) ?? []), diagnostic]);
	}

	for (const [filePath, fileDiagnostics] of byFile) {
		diagnostics.set(vscode.Uri.file(filePath), fileDiagnostics);
	}

	log.appendLine(`Scan finished: ${findings.length} finding(s).`);
}

// "SecureFlow: 3 suspects", or "SecureFlow: no problems found".
function updateStatusBar(count: number) {
	if (count === 0) {
		statusBar.text = '$(shield) SecureFlow: no problems found';
	} else {
		statusBar.text = `$(shield) SecureFlow: ${count} ${count === 1 ? 'suspect' : 'suspects'}`;
	}
	statusBar.tooltip = 'Unconfirmed: found by reading the code, not tested live. Click to see the results.';
	statusBar.show();
}

export function deactivate() {}
