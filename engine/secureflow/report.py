"""Report export (SRS 4.10, FYP-1 part): save a stored scan as an HTML or JSON file.

    python engine/main.py --report html|json <project_folder> [scan_id] [--to <folder>]

The report is built from the project's scan history (secureflow/history.py),
so it shows exactly what was stored: the latest finished scan, or the scan
with the given id (the one opened from the History panel). It is written to
<project>/.secureflow/reports/secureflow-report-<date>-<time>.<html|json>,
or to the folder after --to when the developer chose another location.

The engine prints one JSON object, like the history commands:
    {"saved_to": "<full path>", "scan_id": 3, "started_at": "...", "report_format": "html"}
or, when something goes wrong, {"error": {"kind": ..., "message": ...}} with exit code 1:
    no_scan      the project has no finished scan stored yet ("Run a scan first.")
    not_found    no stored scan of this project has that id
    failed_scan  that scan failed, so it has no results to report
    cannot_write the report folder cannot be written; the extension then asks
                 the developer for another folder
    damaged / unavailable  the history file cannot be read (as in --history)
    invalid      the command itself is wrong

Keeping a report safe to share (RPT-5):
- emails, tokens, AWS-style keys and "password=..." values are replaced by
  [hidden ...] in every text that goes into the report;
- values from the scanned code (paths, file names, reasons) longer than 200
  characters are cut. SecureFlow's own explanations are kept whole: they are
  written by the rules and never contain a secret value.

FYP-1 reports hold the suspects only. Proof, discarded suspects, fixes with
re-test results and the original database check (RPT-3, RPT-4) are FYP-2.
"""

import html
import json
import os
import platform
import re
import sqlite3
import sys
from datetime import datetime

from secureflow import history
from secureflow.constants import REPORT_VALUE_LIMIT, SECUREFLOW_VERSION
from secureflow.fixes import ADVICE

REPORT_FORMAT_VERSION = "1.0"
REPORTS_FOLDER = "reports"  # inside <project>/.secureflow/
FORMATS = ("html", "json")

USAGE = "Usage: python engine/main.py --report html|json <project_folder> [scan_id] [--to <folder>]"

# The sentence at the top of every FYP-1 report.
UNCONFIRMED_NOTE = (
    "Every result in this report is Unconfirmed: it was found by reading the code "
    "and has not been tested live."
)
MASKING_NOTE = "Emails, tokens and keys are masked."

# Short problem names for the report's "Problem" column.
PROBLEM_NAMES = {
    "missing_login": "Missing login check",
    "missing_role_check": "Missing role check",
    "missing_ownership_check": "Missing ownership check",
    "sql_injection": "SQL injection",
    "command_injection": "Command injection",
    "path_traversal": "Path traversal",
    "template_injection": "Template injection",
    "hardcoded_secret": "Secret written in the code",
    "env_file_not_ignored": ".env file not ignored by git",
}


class ReportError(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


# --- Masking (RPT-5) ---------------------------------------------------------

# Each pattern is simple on purpose, so it can be explained. Order matters:
# the "name=value" rule runs first, so its value is hidden as a whole.
SECRET_ASSIGNMENT = re.compile(
    r"\b([A-Za-z_]*(?:password|passwd|pwd|secret|token|api_key|apikey)[A-Za-z_]*)\s*=\s*[^\s,;&]+",
    re.IGNORECASE,
)
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
AWS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
# A token: 24 or more letters and digits in a row, with at least one of each
# (API keys, hex secrets, session ids). Normal words and paths never have
# 24 letters and digits without a separator.
TOKEN = re.compile(r"\b(?=[A-Za-z0-9]*[0-9])(?=[A-Za-z0-9]*[A-Za-z])[A-Za-z0-9]{24,}\b")


def mask(text):
    """Hide emails, tokens, keys and password values in one piece of text."""
    text = SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + "=[hidden]", text)
    text = EMAIL.sub("[hidden email]", text)
    text = AWS_KEY.sub("[hidden key]", text)
    return TOKEN.sub("[hidden token]", text)


def cut(text, limit=REPORT_VALUE_LIMIT):
    """Cut a value from the scanned code that is longer than the limit."""
    if len(text) <= limit:
        return text
    return text[:limit] + "... (cut)"


def safe_value(text):
    """A value from the scanned code: masked, then cut."""
    return cut(mask(text))


def safe_result(result):
    """A copy of a scan result (findings format) with every text made safe.

    Explanations are masked but not cut; every other text is masked and cut.
    """
    def clean(value, key=None):
        if isinstance(value, dict):
            return {name: clean(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [clean(item, key) for item in value]
        if isinstance(value, str):
            return mask(value) if key == "explanation" else safe_value(value)
        return value
    return clean(result)


# --- Loading the scan --------------------------------------------------------

def load_scan(connection, project_path, scan_id=None):
    """The stored scan to report on, as (scan_id, result, methods per finding).

    Without an id: the latest finished scan of this project.
    """
    if scan_id is None:
        scans = [row for row in history.list_scans(connection, project_path)
                 if row["scan_status"] == "completed"]
        if not scans:
            raise ReportError("no_scan", "Run a scan first.")
        scan_id = scans[0]["scan_id"]
    result = history.stored_scan(connection, project_path, scan_id)  # raises ScanNotFound
    if result["scan"]["scan_status"] != "completed":
        raise ReportError("failed_scan", "This scan failed, so it has no results to report.")
    return scan_id, result, finding_methods(connection, scan_id)


def finding_methods(connection, scan_id):
    """The HTTP methods of each finding's route, in the order of stored_findings.

    Findings do not carry methods; the route they point to does. A finding
    that belongs to no route (an exposed secret) gets an empty list.
    """
    rows = connection.execute(
        "SELECT route.http_methods FROM finding LEFT JOIN route USING (route_id)"
        " WHERE finding.scan_id = ? ORDER BY finding.file_path, finding.line_number,"
        " finding.finding_id",
        (scan_id,),
    ).fetchall()
    return [json.loads(methods) if methods else [] for (methods,) in rows]


# --- Building the two formats ------------------------------------------------

def report_header(project_path, scan_id, result, created_at):
    """What both formats say about the report itself."""
    types = sorted({finding["problem_type"] for finding in result["findings"]})
    return {
        "report_format_version": REPORT_FORMAT_VERSION,
        "created_at": created_at,
        "project_name": safe_value(os.path.basename(project_path.rstrip("/\\")) or project_path),
        "scan_id": scan_id,
        "secureflow_version": SECUREFLOW_VERSION,
        "python_version": platform.python_version(),
        "note": UNCONFIRMED_NOTE + " " + MASKING_NOTE,
        # The same plain advice the fix suggestions give, once per problem type.
        "fix_advice": {problem_type: ADVICE.get(problem_type, "") for problem_type in types},
    }


def json_report(header, result):
    """The JSON report: a "report" header, then the scan in the findings format
    (docs/04-findings.schema.json), so tools that read a scan can read it too."""
    return json.dumps({"report": header, **safe_result(result)}, indent=2) + "\n"


def html_report(header, result, methods):
    """The HTML report: one page with an inline style sheet and no scripts,
    so it opens in any browser and can be printed or attached."""
    safe = safe_result(result)
    scan = safe["scan"]
    rows = []
    for finding, route_methods in sorted(
        zip(safe["findings"], methods),
        # High first, then in code order.
        key=lambda pair: (pair[0]["severity"] != "High", pair[0]["file_path"], pair[0]["line_number"]),
    ):
        if finding["url_path"]:
            route = (", ".join(route_methods) + " " if route_methods else "") + finding["url_path"]
        else:
            route = "(no route)"
        severity = finding["severity"]
        rows.append(
            "<tr>"
            f'<td class="sev {severity.lower()}">{e(severity)}</td>'
            f"<td>{e(PROBLEM_NAMES.get(finding['problem_type'], finding['problem_type']))}</td>"
            f'<td class="route"><code>{e(route)}</code></td>'
            f'<td class="file"><code>{e(finding["file_path"])}:{finding["line_number"]}</code></td>'
            f"<td>{e(finding['explanation'])}</td>"
            f"<td>{e(header['fix_advice'].get(finding['problem_type'], ''))}</td>"
            "</tr>"
        )
    if rows:
        table = (
            "<table><thead><tr><th>Severity</th><th>Problem</th><th>Route</th>"
            "<th>File and line</th><th>What we found</th><th>Suggested fix</th></tr></thead>"
            "<tbody>" + "".join(rows) + "</tbody></table>"
        )
    else:
        table = '<p class="muted">No suspects found. This does not prove the app is safe.</p>'

    skipped = ""
    if scan["files_skipped"]:
        items = "".join(f"<li><code>{e(item['file_path'])}</code>: {e(item['reason'])}</li>"
                        for item in scan["files_skipped"])
        skipped = f"<h2>Files not read</h2><ul>{items}</ul>"

    subtitle = " · ".join([
        "Scan of " + local_time(scan["started_at"]),
        "Code-only scan" if scan["scan_mode"] == "code_only" else e(scan["scan_mode"]),
        "SecureFlow " + e(header["secureflow_version"]),
        "Python " + e(header["python_version"]),
    ])
    counts = "".join(
        f'<div class="count"><b>{number}</b><span>{label}</span></div>'
        for number, label in [
            (safe["summary"]["suspects_found"], "suspects"),
            (safe["summary"]["problems_confirmed"], "confirmed"),
            (len(safe["routes"]), "routes"),
            (scan["files_scanned"], "files scanned"),
        ]
    )
    title = "SecureFlow report: " + header["project_name"]
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{e(title)}</title>
<style>{HTML_STYLE}</style>
</head>
<body>
<main>
<h1>{e(title)}</h1>
<p class="muted">{subtitle}</p>
<p class="note">Every result in this report is <b>Unconfirmed</b>: it was found by reading the code and has not been tested live. {e(MASKING_NOTE)}</p>
<div class="counts">{counts}</div>
{table}
{skipped}
<p class="muted small">Report made {e(local_time(header["created_at"]))} from stored scan {header["scan_id"]}.
Suggested fixes are general advice for each kind of problem; SecureFlow: Suggest a fix in VS Code shows the exact change.</p>
</main>
</body>
</html>
"""


def e(text):
    """Escape text for HTML, so characters like < and & cannot break the page."""
    return html.escape(str(text), quote=True)


def local_time(iso_text):
    """'24 Dec 2026, 21:04' in this computer's time zone. Stored times are UTC."""
    try:
        moment = datetime.fromisoformat(iso_text).astimezone()
    except (TypeError, ValueError):
        return str(iso_text)
    return f"{moment.day} {moment:%b %Y, %H:%M}"


HTML_STYLE = """
body { margin: 0; background: #f4f5f7; color: #222; font: 15px/1.45 -apple-system, "Segoe UI", Roboto, Arial, sans-serif; }
main { max-width: 1100px; margin: 24px auto; padding: 32px 40px; background: #fff; border: 1px solid #ddd; }
h1 { margin: 0 0 4px; font-size: 28px; }
h2 { font-size: 18px; margin-top: 28px; }
code { font-family: Consolas, Menlo, monospace; font-size: 0.92em; overflow-wrap: break-word; }
td.route { min-width: 11em; }
td.file { white-space: nowrap; }
.muted { color: #666; }
.small { font-size: 13px; margin-top: 28px; }
.note { background: #fff8e1; border: 1px solid #f0d78c; padding: 10px 14px; }
.counts { display: flex; gap: 16px; margin: 20px 0; flex-wrap: wrap; }
.count { border: 1px solid #ddd; border-radius: 4px; padding: 10px 18px; }
.count b { display: block; font-size: 22px; }
table { width: 100%; border-collapse: collapse; }
th, td { border: 1px solid #ddd; padding: 8px 10px; text-align: left; vertical-align: top; }
th { background: #f0f1f4; }
.sev { font-weight: 700; }
.sev.high { color: #c62828; }
.sev.medium { color: #b26a00; }
@media print { body { background: #fff; } main { border: none; margin: 0; } }
"""


# --- Writing the file --------------------------------------------------------

def report_file_name(report_format, folder, now):
    """secureflow-report-2026-12-24-2104.html; -2, -3, ... if that name is taken."""
    base = "secureflow-report-" + now.strftime("%Y-%m-%d-%H%M")
    name = base + "." + report_format
    number = 2
    while os.path.exists(os.path.join(folder, name)):
        name = f"{base}-{number}.{report_format}"
        number += 1
    return os.path.join(folder, name)


def write_report(text, report_format, folder, now):
    """Write the report and return its full path. Never overwrites a file."""
    try:
        os.makedirs(folder, exist_ok=True)
        path = report_file_name(report_format, folder, now)
        # "x" mode fails instead of overwriting, in case the name was taken meanwhile.
        with open(path, "x", encoding="utf-8", newline="\n") as handle:
            handle.write(text)
    except OSError as error:
        raise ReportError(
            "cannot_write",
            "Could not save the report. Choose another location. (" + (error.strerror or str(error)) + ")",
        ) from error
    return path


def record_report(connection, scan_id, report_format, path, created_at):
    """Add a row to the report table (B.5). A report that cannot be recorded is
    still saved; the reason is returned as a note for standard error."""
    try:
        with connection:
            connection.execute(
                "INSERT INTO report (scan_id, report_format, saved_to_path, created_at) VALUES (?, ?, ?, ?)",
                (scan_id, report_format, path, created_at),
            )
    except sqlite3.Error as error:
        return "Report saved but not recorded in the scan history: " + str(error)
    return None


# --- The command -------------------------------------------------------------

def parse_arguments(arguments):
    """html|json <project_folder> [scan_id] [--to <folder>] -> (format, folder, scan_id, to)."""
    arguments = list(arguments)
    to_folder = None
    if "--to" in arguments:
        where = arguments.index("--to")
        if where + 1 >= len(arguments):
            raise ReportError("invalid", USAGE)
        to_folder = arguments[where + 1]
        del arguments[where:where + 2]
    if len(arguments) not in (2, 3) or arguments[0] not in FORMATS:
        raise ReportError("invalid", USAGE)
    scan_id = None
    if len(arguments) == 3:
        if not arguments[2].isdigit():
            raise ReportError("invalid", "A scan id is a whole number.")
        scan_id = int(arguments[2])
    return arguments[0], arguments[1], scan_id, to_folder


def export(arguments, now=None):
    """Run the --report command. Returns (exit code, dict to print, notes for stderr)."""
    try:
        report_format, folder, scan_id, to_folder = parse_arguments(arguments)
        project_path = os.path.abspath(folder)
        if not os.path.isdir(project_path):
            raise ReportError("invalid", "Not a folder: " + project_path)
        connection = history.open_existing_history(project_path)
        if connection is None:
            raise ReportError("no_scan", "Run a scan first.")
        try:
            scan_id, result, methods = load_scan(connection, project_path, scan_id)
            now = now or datetime.now().astimezone()
            created_at = now.isoformat(timespec="seconds")
            header = report_header(project_path, scan_id, result, created_at)
            if report_format == "html":
                text = html_report(header, result, methods)
            else:
                text = json_report(header, result)
            target = os.path.abspath(to_folder) if to_folder else os.path.join(
                project_path, history.HISTORY_FOLDER, REPORTS_FOLDER)
            path = write_report(text, report_format, target, now)
            note = record_report(connection, scan_id, report_format, path, created_at)
        finally:
            connection.close()
    except ReportError as error:
        return 1, error_output(error.kind, str(error)), []
    except history.ScanNotFound as error:
        return 1, error_output("not_found", str(error)), []
    except history.HistoryDamaged as error:
        return 1, error_output("damaged", str(error)), []
    except history.HistoryUnavailable as error:
        return 1, error_output("unavailable", str(error)), []
    except sqlite3.OperationalError as error:
        return 1, error_output("unavailable", "Scan history could not be opened: " + str(error)), []
    except sqlite3.DatabaseError as error:
        return 1, error_output("damaged", "Scan history could not be opened: " + str(error)), []
    output = {"saved_to": path, "scan_id": scan_id, "started_at": result["scan"]["started_at"],
              "report_format": report_format}
    return 0, output, [note] if note else []


def error_output(kind, message):
    return {"error": {"kind": kind, "message": message}}


def main(arguments):
    code, output, notes = export(arguments)
    for note in notes:
        print("SecureFlow: " + note, file=sys.stderr)
    print(json.dumps(output, indent=2))
    return code
