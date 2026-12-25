# 21. Report export (SRS 4.10, FYP-1 part)

The developer can save the results of a scan as a report file, to keep, share with a teammate or attach to a project submission. FYP-1 reports hold the **suspects** of a code-only scan; every one is labelled Unconfirmed. Proof, discarded suspects, fixes with re-test results and the original database check are added in FYP-2 (RPT-3, RPT-4).

## How it works, in short
1. The developer clicks **Export report** in the Results summary card (or runs "SecureFlow: Export Report").
2. A quick pick asks for the format: **HTML report** (easy to read and share) or **JSON report** (for tools and scripts).
3. The extension runs `python engine/main.py --report html|json <project> [scan_id]`. The engine reads the scan from the project's scan history, builds the report, hides secrets, writes the file and adds a row to the `report` table.
4. A notification says **Report saved: .secureflow/reports/secureflow-report-2026-12-24-2104.html** with **Open report**.

Why the engine builds the report from the history and not from the panel: the history already holds everything a report needs (scan, routes, findings), the engine already reads it for the History panel, and the same command can export any stored scan by its id. The extension passes the id when a stored scan from the History is on screen; otherwise the engine takes the latest finished scan.

## The command
```
python engine/main.py --report html|json <project_folder> [scan_id] [--to <folder>]
```
It prints one JSON object:
```json
{"saved_to": "/full/path/.secureflow/reports/secureflow-report-2026-12-24-2104.html",
 "scan_id": 3, "started_at": "2026-12-24T16:04:00+00:00", "report_format": "html"}
```
or `{"error": {"kind": ..., "message": ...}}` with exit code 1. The kinds:

| kind | when | what the developer sees |
|---|---|---|
| `no_scan` | no finished scan is stored | "Run a scan first." |
| `not_found` | no stored scan of this project has that id | the message |
| `failed_scan` | that scan failed, so it has no results | the message |
| `cannot_write` | the report folder cannot be written | "Could not save the report. Choose another location." with a folder picker; the extension then runs the command again with `--to <folder>` |
| `damaged` / `unavailable` | the history file cannot be read (as in `--history`) | the message |
| `invalid` | the command itself is wrong | the message |

## Where the file goes (RPT-6)
`<project>/.secureflow/reports/secureflow-report-<YYYY-MM-DD>-<HHMM>.<html|json>`, in local time. A second report in the same minute gets `-2`, `-3`, ...; a report never overwrites a file. With `--to <folder>` the file goes to that folder instead. The `.secureflow` folder already holds the scan history, so reports stay out of the developer's code.

## What is inside
Both formats have the project name, the scan date, the scan mode, the SecureFlow and Python versions, the Unconfirmed note and, for each finding, its severity, problem, route (with HTTP methods, or "(no route)" for exposed secrets), file and line, the explanation and the suggested fix.

- **HTML**: one page with an inline style sheet and no scripts, so it opens in any browser and prints cleanly. Counts (suspects, confirmed, routes, files scanned), then a table with High findings first, then files the scan could not read.
- **JSON**: a `report` header (`report_format_version`, `created_at`, `project_name`, `scan_id`, `secureflow_version`, `python_version`, `note`, `fix_advice` per problem type), followed by the scan in the findings format (`docs/04-findings.schema.json`). Without the header it passes the same schema check as a scan, so any tool that reads a scan can read a report.

The **suggested fix** is the plain advice the fix suggestions give for each problem type (`ADVICE` in `engine/secureflow/fixes.py`). The exact code change is not put in the report: it depends on the code as it is now, which may differ from the stored scan, and "SecureFlow: Suggest a fix" shows it in VS Code.

## Keeping a report safe to share (RPT-5)
Every text that goes into the report passes through `mask()` in `engine/secureflow/report.py`:

| what | rule | becomes |
|---|---|---|
| password-like value | a name containing `password`, `passwd`, `pwd`, `secret`, `token`, `api_key` or `apikey`, then `=` and a value | `NAME=[hidden]` |
| email address | `name@domain.tld` | `[hidden email]` |
| AWS access key | `AKIA` + 16 capitals or digits | `[hidden key]` |
| token | 24 or more letters and digits in a row, with at least one of each | `[hidden token]` |

Values from the scanned code (paths, file names, reasons a file was skipped) longer than 200 characters are cut and end with `... (cut)` (`REPORT_VALUE_LIMIT` in `constants.py`). SecureFlow's own explanations are masked but never cut: they are written by the rules, are at most about 500 characters, and never hold a secret value (the secrets rules never repeat the value). Normal paths, Flask paths such as `/<int:id>/delete` and file names are left alone; a test checks this.

## Code
- Engine: `engine/secureflow/report.py`; `--report` in `engine/main.py`; `SECUREFLOW_VERSION` and `REPORT_VALUE_LIMIT` in `engine/secureflow/constants.py`.
- Extension: `extension/src/reportExport.ts` (format picker, "Choose location", "Report saved"); the button in `resultsView.ts`; the command in `extension.ts` and `package.json` (enabled by the `secureflow.hasResults` context key).
- Database: one `report` row per saved report (`scan_id`, `report_format`, `saved_to_path`, `created_at`). If the row cannot be written (for example the file is locked) the report is still saved and the reason goes to the SecureFlow log.

## Tests
`engine/tests/test_report.py` (18 tests): no history gives "Run a scan first."; the file goes to `.secureflow/reports` with the right name and a `report` row; the latest finished scan is used even when a newer scan failed; a stored scan can be chosen by id; unknown ids and failed scans are refused; a second report in the same minute gets a new name; `--to` works and an unwritable folder gives `cannot_write`; the JSON report passes the schema check; the HTML report lists every finding with route and advice, escapes `<int:...>`, has no script and never contains the secret value; an empty scan says nothing was found; masking and cutting; the command line; and `SECUREFLOW_VERSION` equals the version in `extension/package.json`. `extension/src/test/extension.test.ts` checks the button is shown for finished and stored scans, greyed out before any scan and absent on a failed scan.

## Known limits
- A report shows the scan as stored. If the latest scan could not be stored (the history file was locked), the engine uses the newest stored scan and the extension warns that the report shows an older scan.
- Another location is offered when the default folder cannot be written, as in the use case's exception flow; there is no folder choice on every export.
- The masking rules are simple on purpose. A secret shorter than 24 characters that is not written as `name=value` is not hidden, but no FYP-1 report text contains code values other than paths and file names.
