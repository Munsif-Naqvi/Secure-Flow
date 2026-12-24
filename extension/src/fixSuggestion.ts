import * as vscode from 'vscode';
import * as fs from 'fs';
import * as path from 'path';
import { runEngine } from './engine';
import { applyEdits, changeSummary, editsByFile } from './fixEdits';
import { LastScan } from './markPublic';
import { Finding, FixEdit, FixSuggestion } from './types';

// "Suggest a fix" (SRS 4.9, FYP-1 part): the engine works out a rule-based
// fix (main.py --suggest-fix, docs/20-fix-suggestions.md), the extension
// shows it side by side (FIX-2) and changes the file only when the developer
// clicks "Apply fix" (FIX-3). The change is one undo step (FIX-5). Nothing is
// written if the file changed since the scan (FIX-9).
//
// Re-testing live after a fix is FYP-2. Here the project is scanned again,
// so the suspect should leave the list.

export const SUGGEST_FIX_COMMAND = 'secureflow.suggestFix';

// The right-hand side of the preview is a read-only document that only
// exists in memory, under this made-up scheme: secureflow-fix:/app.py?1
export const PREVIEW_SCHEME = 'secureflow-fix';

// Gives VS Code the text of each preview document.
export class FixPreviewContent implements vscode.TextDocumentContentProvider {
	private texts = new Map<string, string>();
	private count = 0;

	// Stores the text and returns the address of a new preview document.
	add(filePath: string, text: string): vscode.Uri {
		this.count += 1;
		const uri = vscode.Uri.from({ scheme: PREVIEW_SCHEME, path: '/' + filePath, query: String(this.count) });
		this.texts.set(uri.toString(), text);
		return uri;
	}

	forget(uri: vscode.Uri) {
		this.texts.delete(uri.toString());
	}

	provideTextDocumentContent(uri: vscode.Uri): string {
		return this.texts.get(uri.toString()) ?? '';
	}
}

// Asks the engine for the fix, shows it and applies it if the developer agrees.
// Returns true when the file was changed (the caller then scans again).
export async function suggestFix(
	engineMain: string, log: vscode.OutputChannel, scan: LastScan, finding: Finding, previews: FixPreviewContent
): Promise<boolean> {
	if (changedSinceScan(scan, scan.fileOf(finding))) {
		return false;
	}

	const suggestion = await askEngine(engineMain, log, scan, finding);
	if (!suggestion) {
		return false;
	}
	if (suggestion.status === 'finding_not_found') {
		vscode.window.showWarningMessage(`${finding.file_path} changed since the scan. Scan again before applying the fix.`);
		return false;
	}
	if (suggestion.status !== 'fix_available') {
		await showAdviceOnly(suggestion);
		return false;
	}

	// Every file the fix touches must be unchanged since the scan.
	const byFile = editsByFile(suggestion.edits);
	for (const filePath of byFile.keys()) {
		if (changedSinceScan(scan, path.join(scan.projectPath, filePath))) {
			return false;
		}
	}

	// One side-by-side preview per file: the file now on the left, after the fix on the right.
	// A fix may create a file (.gitignore): then the left side is an empty page.
	const opened: vscode.Uri[] = [];
	for (const [filePath, edits] of byFile) {
		const fullPath = path.join(scan.projectPath, filePath);
		let left: vscode.Uri;
		let now = '';
		if (fs.existsSync(fullPath)) {
			const document = await vscode.workspace.openTextDocument(vscode.Uri.file(fullPath));
			left = document.uri;
			now = document.getText();
		} else {
			left = previews.add(filePath, '');
			opened.push(left);
		}
		const previewUri = previews.add(filePath, applyEdits(now, edits));
		opened.push(previewUri);
		const note = now === '' && !fs.existsSync(fullPath) ? 'new file' : 'left: now, right: after the fix';
		await vscode.commands.executeCommand('vscode.diff', left, previewUri,
			`Fix preview: ${filePath} (${note})`, { preview: false });
	}

	const choice = await vscode.window.showInformationMessage(
		`Apply this fix? ${suggestion.title}.`,
		{
			modal: true,
			detail: `${changeSummary(suggestion.edits)}. You can undo it with Ctrl+Z.\n\n`
				+ 'After the fix SecureFlow scans again, and this suspect should leave the list. '
				+ 'Testing it live comes in a later version.\n\n'
				+ `Why: ${suggestion.advice}`,
		},
		'Apply fix'
	);

	let applied = false;
	if (choice === 'Apply fix') {
		applied = await applyFix(scan, byFile);
	}
	await closePreviews(opened);
	opened.forEach((uri) => previews.forget(uri));
	return applied;
}

async function askEngine(
	engineMain: string, log: vscode.OutputChannel, scan: LastScan, finding: Finding
): Promise<FixSuggestion | undefined> {
	try {
		const output = await runEngine(engineMain, ['--suggest-fix', scan.projectPath, finding.file_path,
			String(finding.line_number), finding.problem_type], log);
		if (output.exitCode !== 0) {
			throw new Error(`The engine stopped with exit code ${output.exitCode}.`);
		}
		return JSON.parse(output.stdout) as FixSuggestion;
	} catch (error) {
		log.appendLine(`Fix suggestion failed: ${error}`);
		vscode.window.showErrorMessage('SecureFlow could not work out a fix. Your files were not changed.');
		return undefined;
	}
}

// FIX-8: no rule fits, so no change is offered, only plain advice.
async function showAdviceOnly(suggestion: FixSuggestion) {
	const choice = await vscode.window.showInformationMessage(
		'No automatic fix for this one.',
		{ modal: true, detail: `${suggestion.reason}\n\nWhat to do: ${suggestion.advice}` },
		'Copy advice'
	);
	if (choice === 'Copy advice') {
		await vscode.env.clipboard.writeText(suggestion.advice);
	}
}

// FIX-9: the line numbers come from the scan. If the file changed since then
// (unsaved edits, or saved after the scan started), they may be wrong.
function changedSinceScan(scan: LastScan, filePath: string): boolean {
	const name = vscode.workspace.asRelativePath(filePath);
	const open = vscode.workspace.textDocuments.find((document) => document.uri.fsPath === filePath);
	const changed = (open?.isDirty ?? false) || (fs.existsSync(filePath) && fs.statSync(filePath).mtimeMs > scan.startedAt);
	if (changed) {
		vscode.window.showWarningMessage(`${name} changed since the scan. Scan again before applying the fix.`);
	}
	return changed;
}

// Writes all edits as one WorkspaceEdit, so Ctrl+Z undoes the fix in one step
// (FIX-5), then saves, because the engine reads the files from disk.
async function applyFix(scan: LastScan, byFile: Map<string, FixEdit[]>): Promise<boolean> {
	// Check again: the developer may have typed in the file while the preview was open.
	for (const filePath of byFile.keys()) {
		if (changedSinceScan(scan, path.join(scan.projectPath, filePath))) {
			return false;
		}
	}
	const workspaceEdit = new vscode.WorkspaceEdit();
	const uris: vscode.Uri[] = [];
	for (const [filePath, edits] of byFile) {
		const uri = vscode.Uri.file(path.join(scan.projectPath, filePath));
		uris.push(uri);
		if (!fs.existsSync(uri.fsPath)) {
			// The fix makes a new file (for example .gitignore): create it and fill it in the same step.
			workspaceEdit.createFile(uri, { ignoreIfExists: true });
			workspaceEdit.insert(uri, new vscode.Position(0, 0), applyEdits('', edits));
			continue;
		}
		const document = await vscode.workspace.openTextDocument(uri);
		const eol = document.eol === vscode.EndOfLine.CRLF ? '\r\n' : '\n';
		for (const edit of edits) {
			workspaceEdit.replace(document.uri, editRange(document, edit), editText(document, edit, eol));
		}
	}
	if (!(await vscode.workspace.applyEdit(workspaceEdit))) {
		vscode.window.showErrorMessage('SecureFlow could not change the file. Nothing was changed.');
		return false;
	}
	for (const uri of uris) {
		await (await vscode.workspace.openTextDocument(uri)).save();
	}
	return true;
}

// Whole lines are replaced: from the start of line `line` to the start of the
// first line that is kept. Lines count from 1 in the engine, from 0 in VS Code.
function editRange(document: vscode.TextDocument, edit: FixEdit): vscode.Range {
	const start = edit.line - 1;
	if (start >= document.lineCount) {
		const end = document.lineAt(document.lineCount - 1).range.end;
		return new vscode.Range(end, end); // after the last line
	}
	const stop = start + edit.remove;
	const end = stop >= document.lineCount
		? document.lineAt(document.lineCount - 1).range.end
		: new vscode.Position(stop, 0);
	return new vscode.Range(new vscode.Position(start, 0), end);
}

function editText(document: vscode.TextDocument, edit: FixEdit, eol: string): string {
	const start = edit.line - 1;
	if (start >= document.lineCount) {
		return edit.insert.map((line) => eol + line).join(''); // added after the last line
	}
	if (start + edit.remove >= document.lineCount) {
		return edit.insert.join(eol); // replaces up to the end of the file
	}
	return edit.insert.map((line) => line + eol).join('');
}

async function closePreviews(previewUris: vscode.Uri[]) {
	const wanted = new Set(previewUris.map((uri) => uri.toString()));
	const tabs = vscode.window.tabGroups.all.flatMap((group) => group.tabs).filter(
		(tab) => tab.input instanceof vscode.TabInputTextDiff && wanted.has(tab.input.modified.toString())
	);
	if (tabs.length > 0) {
		await vscode.window.tabGroups.close(tabs);
	}
}
