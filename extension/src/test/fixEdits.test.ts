import * as assert from 'assert';
import { applyEdits, changeSummary, editsByFile } from '../fixEdits';

// Fix edits (docs/20-fix-suggestions.md): at line N (from 1) remove some
// lines and insert others. All line numbers refer to the text before any edit.
suite('SecureFlow: applying fix edits', () => {
	const app = ['from flask import Flask', '', '@app.route("/orders")', 'def orders():', '    return "x"  # keep me'].join('\n');

	test('inserts a decorator above the def line and keeps every other line', () => {
		const result = applyEdits(app, [{ file_path: 'app.py', line: 4, remove: 0, insert: ['@login_required'] }]);
		assert.strictEqual(result, ['from flask import Flask', '', '@app.route("/orders")', '@login_required',
			'def orders():', '    return "x"  # keep me'].join('\n'));
	});

	test('two edits use the line numbers of the original text', () => {
		const result = applyEdits(app, [
			{ file_path: 'app.py', line: 2, remove: 0, insert: ['from flask_login import login_required'] },
			{ file_path: 'app.py', line: 4, remove: 0, insert: ['@login_required'] },
		]);
		assert.strictEqual(result.split('\n')[1], 'from flask_login import login_required');
		assert.strictEqual(result.split('\n')[4], '@login_required');
		assert.strictEqual(result.split('\n')[5], 'def orders():');
	});

	test('moving a line: remove it above, insert it below', () => {
		const text = ['@login_required', '@app.route("/s")', 'def s():'].join('\n');
		const result = applyEdits(text, [
			{ file_path: 'app.py', line: 1, remove: 1, insert: [] },
			{ file_path: 'app.py', line: 3, remove: 0, insert: ['@login_required'] },
		]);
		assert.strictEqual(result, ['@app.route("/s")', '@login_required', 'def s():'].join('\n'));
	});

	test('keeps Windows line endings', () => {
		const result = applyEdits('a\r\nb\r\n', [{ file_path: 'x', line: 2, remove: 0, insert: ['new'] }]);
		assert.strictEqual(result, 'a\r\nnew\r\nb\r\n');
	});

	test('groups edits by file and counts the change', () => {
		const edits = [
			{ file_path: 'a.py', line: 1, remove: 0, insert: ['x', 'y'] },
			{ file_path: 'b.py', line: 3, remove: 1, insert: ['z'] },
		];
		assert.deepStrictEqual([...editsByFile(edits).keys()], ['a.py', 'b.py']);
		assert.strictEqual(changeSummary(edits), '3 lines added, 1 line removed');
		assert.strictEqual(changeSummary([edits[0]]), '2 lines added, none removed');
	});
});
