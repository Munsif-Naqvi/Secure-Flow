// The parts of the engine's JSON output the extension uses.
// Full format: docs/04-findings.schema.json.

export interface Finding {
	finding_match_key: string;
	problem_type: string;
	severity: string;
	finding_status: string;
	url_path: string;
	file_path: string;
	line_number: number;
	explanation: string;
}

export interface Route {
	url_path: string;
	http_methods: string[];
	file_path: string;
	line_number: number;
	protections_found: string[];
}

export interface ScanResult {
	schema_version: string;
	scan: {
		scan_mode: string;
		scan_status: string; // completed | cancelled | failed
		started_at: string;
		files_scanned: number;
		error_message?: string; // only on a failed scan
	};
	routes: Route[];
	findings: Finding[];
	summary: { suspects_found: number; problems_confirmed: number };
}

// One row of the scan history: what `main.py --history list` prints per scan.
export interface StoredScan {
	scan_id: number;
	scan_mode: 'full' | 'code_only';
	scan_status: 'completed' | 'cancelled' | 'failed';
	started_at: string;
	finished_at: string | null;
	suspects_found: number;
	problems_confirmed: number;
}

// What `main.py --history list <folder>` prints.
export interface HistoryList {
	scans: StoredScan[];
	old_scans_limit: number;
	old_scans_past_limit: number[];
}

// What every `--history` command prints when it fails (exit code 1).
// kind: damaged | unavailable | not_found | invalid (see engine/secureflow/history_commands.py)
export interface HistoryError {
	error: { kind: string; message: string };
}

// What `main.py --history compare <folder> <a> <b>` prints (HIST-6, HIST-8).
export interface CompareResult {
	earlier: StoredScan;
	later: StoredScan;
	modes_differ: boolean;
	new: Finding[]; // only in the later scan
	still_there: Finding[]; // in both (shown with the later scan's place)
	gone: Finding[]; // only in the earlier scan
}
