import * as vscode from 'vscode';
import * as path from 'path';
import { runEngine } from './engine';
import { ScanResult } from './types';

// "Export report" (SRS 4.10, FYP-1 part): saves the scan on screen as an
// HTML or JSON report. The engine builds and writes the file from the scan
// history (main.py --report, engine/secureflow/report.py); the extension asks
// for the format and shows where the file went.
//
// Reports are saved in <project>/.secureflow/reports (RPT-6). If that folder
// cannot be written, the developer is asked for another one.

export const EXPORT_REPORT_COMMAND = 'secureflow.exportReport';

// The scan the results panel shows. storedScanId is set when it is an older
// scan opened from the History panel; otherwise it is the latest scan.
export interface ScanOnScreen {
	projectPath: string;
	result: ScanResult;
	storedScanId?: number;
}

// What `main.py --report` prints.
interface ReportOutput {
	saved_to?: string;
	scan_id?: number;
	started_at?: string;
	error?: { kind: string; message: string };
}

const FORMATS: (vscode.QuickPickItem & { format: 'html' | 'json' })[] = [
	{ label: 'HTML report', description: 'easy to read and share', format: 'html' },
	{ label: 'JSON report', description: 'for tools and scripts', format: 'json' },
];

export async function exportReport(engineMain: string, log: vscode.OutputChannel, scan: ScanOnScreen | undefined) {
	// RPT-7: nothing to export until a scan has finished.
	if (!scan || scan.result.scan.scan_status !== 'completed') {
		vscode.window.showInformationMessage('Run a scan first.');
		return;
	}

	const picked = await vscode.window.showQuickPick(FORMATS, {
		placeHolder: 'Choose the report format (saved to .secureflow/reports)',
	});
	if (!picked) {
		return; // the developer pressed Escape
	}

	const args = ['--report', picked.format, scan.projectPath];
	if (scan.storedScanId !== undefined) {
		args.push(String(scan.storedScanId));
	}

	let output = await askEngine(engineMain, args, log);
	if (output?.error?.kind === 'cannot_write') {
		// The exception flow of the use case: ask for another folder and try once more.
		log.appendLine(output.error.message);
		const choice = await vscode.window.showErrorMessage(
			'Could not save the report. Choose another location.', 'Choose location'
		);
		if (choice !== 'Choose location') {
			return;
		}
		const folders = await vscode.window.showOpenDialog({
			canSelectFolders: true, canSelectFiles: false, canSelectMany: false, openLabel: 'Save report here',
		});
		if (!folders || folders.length === 0) {
			return;
		}
		output = await askEngine(engineMain, [...args, '--to', folders[0].fsPath], log);
	}
	if (!output) {
		return;
	}
	if (output.error || !output.saved_to) {
		showEngineError(output.error, log);
		return;
	}

	// The latest scan is read back from the history. If that scan could not be
	// stored (for example the history file was locked), the engine used the
	// newest scan it has, which is older than the one on screen: say so.
	if (scan.storedScanId === undefined && output.started_at !== scan.result.scan.started_at) {
		vscode.window.showWarningMessage(
			'The latest scan was not saved to the scan history, so the report shows an older stored scan. See the SecureFlow log.'
		);
	}

	const shown = path.relative(scan.projectPath, output.saved_to);
	const where = shown.startsWith('..') || path.isAbsolute(shown) ? output.saved_to : shown;
	const open = await vscode.window.showInformationMessage(`Report saved: ${where}`, 'Open report');
	if (open === 'Open report') {
		await openReport(output.saved_to, picked.format);
	}
}

// Runs the engine and reads its JSON. Returns undefined (after telling the
// developer) when the engine could not be run or printed something else.
async function askEngine(engineMain: string, args: string[], log: vscode.OutputChannel): Promise<ReportOutput | undefined> {
	try {
		const run = await runEngine(engineMain, args, log);
		return JSON.parse(run.stdout) as ReportOutput;
	} catch (error) {
		log.appendLine(`Report export failed: ${error}`);
		const choice = await vscode.window.showErrorMessage('SecureFlow could not save the report.', 'Open log');
		if (choice === 'Open log') {
			log.show();
		}
		return undefined;
	}
}

function showEngineError(error: ReportOutput['error'], log: vscode.OutputChannel) {
	const message = error?.message ?? 'SecureFlow could not save the report.';
	log.appendLine(`Report export: ${message}`);
	if (error?.kind === 'no_scan') {
		vscode.window.showInformationMessage(message);
	} else {
		vscode.window.showErrorMessage(message);
	}
}

// The HTML report opens in the developer's browser; the JSON report opens in
// the editor.
async function openReport(filePath: string, format: 'html' | 'json') {
	const uri = vscode.Uri.file(filePath);
	if (format === 'html') {
		await vscode.env.openExternal(uri);
	} else {
		await vscode.window.showTextDocument(uri);
	}
}
