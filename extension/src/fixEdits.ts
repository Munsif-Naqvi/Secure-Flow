import { FixEdit } from './types';

// The fix edits as plain text work, with no VS Code parts, so the unit tests
// can check them. The engine's secureflow/fixes.py has the same function
// (apply_edits) for its own tests.

// The edits of a fix, grouped by file (most fixes touch one file).
export function editsByFile(edits: FixEdit[]): Map<string, FixEdit[]> {
	const byFile = new Map<string, FixEdit[]>();
	for (const edit of edits) {
		byFile.set(edit.file_path, [...(byFile.get(edit.file_path) ?? []), edit]);
	}
	return byFile;
}

// The file's text after the edits. Line numbers in the edits refer to the
// text before any edit, so we apply them from the bottom up: an edit lower
// down never moves the lines of one higher up.
export function applyEdits(text: string, edits: FixEdit[]): string {
	const eol = text.includes('\r\n') ? '\r\n' : '\n';
	const lines = text.split(eol);
	const sorted = [...edits].sort((a, b) => b.line - a.line);
	for (const edit of sorted) {
		lines.splice(edit.line - 1, edit.remove, ...edit.insert);
	}
	return lines.join(eol);
}

// "1 line added, none removed": the summary shown with the preview.
export function changeSummary(edits: FixEdit[]): string {
	const added = edits.reduce((sum, edit) => sum + edit.insert.length, 0);
	const removed = edits.reduce((sum, edit) => sum + edit.remove, 0);
	const count = (n: number, word: string) => (n === 0 ? 'none' : `${n} ${word}${n === 1 ? '' : 's'}`);
	return `${count(added, 'line')} added, ${removed === 0 ? 'none' : count(removed, 'line')} removed`;
}
