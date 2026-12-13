import * as vscode from 'vscode';
import * as path from 'path';
import { execFile } from 'child_process';

// Everything the extension needs to run the Python engine (engine/main.py)
// as a child process. Used for scans and for the scan history commands.

// What one run of the engine gave back.
export interface EngineRun {
	exitCode: number;
	stdout: string;
}

// Where engine/main.py is.
// - Development (F5) and tests: the engine in the repo, next to the extension folder:
//   <repo>/extension (this extension) and <repo>/engine/main.py.
//   So engine edits are picked up without repackaging.
// - Installed from the .vsix: the copy packed inside the extension folder
//   (copy-engine.js puts it there when packaging).
export function findEngine(context: vscode.ExtensionContext): string {
	if (context.extensionMode !== vscode.ExtensionMode.Production) {
		return path.join(context.extensionPath, '..', 'engine', 'main.py');
	}
	return path.join(context.extensionPath, 'engine', 'main.py');
}

// Runs `python engine/main.py <args>`. Resolves even when the engine exits
// with an error code, because the history commands print their error as JSON
// (exit code 1) and the caller wants to read it. Rejects only when Python
// could not be started at all.
// If `python` is not installed (common on macOS and Linux), tries `python3`.
export async function runEngine(
	engineMain: string, args: string[], log: vscode.OutputChannel
): Promise<EngineRun> {
	try {
		return await runPython('python', [engineMain, ...args], log);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === 'ENOENT') {
			return await runPython('python3', [engineMain, ...args], log);
		}
		throw error;
	}
}

function runPython(command: string, args: string[], log: vscode.OutputChannel): Promise<EngineRun> {
	return new Promise((resolve, reject) => {
		execFile(command, args, (error, stdout, stderr) => {
			if (stderr) {
				log.appendLine(stderr);
			}
			// error.code is a number when the program ran and exited with an
			// error code; it is a string such as 'ENOENT' when it never started.
			if (error && typeof error.code !== 'number') {
				reject(error);
				return;
			}
			resolve({ exitCode: error ? (error.code as number) : 0, stdout });
		});
	});
}
