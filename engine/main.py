"""SecureFlow engine: command-line entry point.

Usage:
    python engine/main.py [--save-history] <project_folder>
    python engine/main.py --history <command> <project_folder> [scan_id ...]
    python engine/main.py --suggest-fix <project_folder> <file_path> <line_number> <problem_type>
    python engine/main.py --report html|json <project_folder> [scan_id] [--to <folder>]

Prints the scan result as JSON on standard output, in the format of
docs/04-findings.schema.json.

With --save-history the scan is also stored in the project's scan history
database, <project_folder>/.secureflow/secureflow.db (secureflow/history.py,
SRS 4.12). The VS Code extension always passes it. Without it the engine
writes nothing, so tests and the scorer leave the corpus folders untouched.

With --history the engine does not scan: it lists, shows, compares or deletes
stored scans for the "Show Scan History" panel (secureflow/history_commands.py).

With --suggest-fix the engine prints the rule-based fix for one finding
(secureflow/fixes.py, SRS 4.9). It never writes the file itself.

With --report the engine does not scan: it saves a stored scan as an HTML or
JSON report in <project_folder>/.secureflow/reports (secureflow/report.py,
SRS 4.10).

Midterm step 4: the engine finds the Flask routes (secureflow/routes.py),
detects each route's login protections (secureflow/protections.py) and lists
them under "routes". Routes that only return fixed, harmless content are
labelled as public content (secureflow/public_content.py), and routes the
developer marked as public are labelled too (secureflow/developer_marks.py). Then the missing-login rule (secureflow/rules.py) turns
every unprotected, non-public route into an Unconfirmed finding, and the
role-check rule (secureflow/role_check.py) flags admin-style routes that check
the login but not the role. The ownership-check rule (secureflow/ownership_check.py)
flags logged-in routes that open another user's record by a visitor-chosen value.
"""

import json
import os
import sqlite3
import sys
from datetime import datetime, timezone

from secureflow import fixes, history, history_commands, report
from secureflow.developer_marks import add_developer_marks
from secureflow.ownership_check import missing_ownership_findings
from secureflow.protections import add_protections
from secureflow.public_content import add_public_content
from secureflow.routes import collect_files, find_routes, parse_files
from secureflow.role_check import missing_role_findings
from secureflow.rules import missing_login_findings
from secureflow.sql_injection import sql_injection_findings
from secureflow.command_injection import command_injection_findings
from secureflow.path_traversal import path_traversal_findings
from secureflow.template_injection import template_injection_findings
from secureflow.secrets import hardcoded_secret_findings
from secureflow.env_file import env_file_findings

# Folders that never contain the developer's own app code.
SKIPPED_FOLDERS = {".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".secureflow"}


def now_iso():
    """Current time as an ISO 8601 string, for started_at / finished_at."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def find_python_files(project_path):
    """Return the relative paths (forward slashes) of all .py files, sorted."""
    found = []
    for folder, subfolders, files in os.walk(project_path):
        # Editing the list in place tells os.walk not to go into these folders.
        subfolders[:] = [name for name in subfolders if name not in SKIPPED_FOLDERS]
        for name in files:
            if name.endswith(".py"):
                full_path = os.path.join(folder, name)
                relative = os.path.relpath(full_path, project_path)
                found.append(relative.replace(os.sep, "/"))
    return sorted(found)


def scan(project_path):
    """Build the scan result as a Python dict (turned into JSON by main)."""
    started_at = now_iso()
    analysis = analyse(project_path)
    return {
        "schema_version": "1.0",
        "scan": {
            "project_path": project_path,
            "scan_mode": "code_only",
            "scan_status": "completed",
            "started_at": started_at,
            "finished_at": now_iso(),
            "files_scanned": len(analysis.files),
            "files_skipped": analysis.files_skipped,
        },
        "routes": [route.to_dict() for route in analysis.routes],
        "findings": analysis.findings,
        "summary": {
            "suspects_found": len(analysis.findings),
            "problems_confirmed": 0,  # Only a live test can confirm (FYP-2).
        },
    }


class Analysis:
    """Everything one scan learned. The fix command (--suggest-fix) needs the
    parsed files and routes too, not only the findings."""

    def __init__(self, files, routes, findings, files_skipped):
        self.files = files
        self.routes = routes
        self.findings = findings
        self.files_skipped = files_skipped


def analyse(project_path):
    """Run every rule on the project and return an Analysis."""
    python_files = find_python_files(project_path)
    trees, files_skipped = parse_files(project_path, python_files)
    files = collect_files(trees)
    routes = find_routes(files)
    add_protections(routes, files)
    # Unprotected routes that only return fixed, harmless content are labelled
    # "public_content:static_response" so the missing-login rule skips them.
    add_public_content(routes, files, project_path)
    # Routes the developer marked as public (a "# secureflow: public" comment
    # or .secureflow/route_decisions.json) are labelled so they are not flagged.
    files_skipped += add_developer_marks(routes, project_path)

    findings = missing_login_findings(routes)
    # Admin-style routes that check the login but not the role (rules part 9).
    findings += missing_role_findings(routes, files)
    # Logged-in routes that open a user's record by a visitor-chosen value,
    # with no check that the record belongs to the visitor (rules part 10).
    findings += missing_ownership_findings(routes, files, project_path)
    # Visitor values used unsafely (unsafe input, rules part 5): SQL text, shell
    # commands, file paths and templates.
    findings += sql_injection_findings(routes)
    findings += command_injection_findings(routes)
    findings += path_traversal_findings(routes)
    findings += template_injection_findings(routes)
    # Exposed secrets (rules part 11). They belong to no route: a fixed secret
    # written in the code, and a .env file that .gitignore does not cover.
    findings += hardcoded_secret_findings(files)
    findings += env_file_findings(project_path)
    # Keep the list in code order (file, then line), whatever rule found each one.
    findings.sort(key=lambda finding: (finding["file_path"], finding["line_number"]))
    return Analysis(files, routes, findings, files_skipped)


def main(argv):
    arguments = argv[1:]
    if arguments[:1] == ["--history"]:
        return history_commands.main(arguments[1:])
    if arguments[:1] == ["--suggest-fix"]:
        return suggest_fix_command(arguments[1:])
    if arguments[:1] == ["--report"]:
        return report.main(arguments[1:])
    save = "--save-history" in arguments
    if save:
        arguments.remove("--save-history")
    if len(arguments) != 1:
        print("Usage: python engine/main.py [--save-history] <project_folder>", file=sys.stderr)
        return 2

    project_path = os.path.abspath(arguments[0])
    if not os.path.isdir(project_path):
        print("Not a folder: " + project_path, file=sys.stderr)
        return 2

    started_at = now_iso()
    try:
        result = scan(project_path)
    except Exception as error:
        # HIST-2: failed scans are stored too. Then fail as before.
        if save:
            save_to_history(failed_result(project_path, started_at, error))
        raise

    if save:
        save_to_history(result)
    print(json.dumps(result, indent=2))
    return 0


def suggest_fix_command(arguments):
    """--suggest-fix <project_folder> <file_path> <line_number> <problem_type>

    Scans the project again, finds that finding and prints its fix suggestion
    as JSON (secureflow/fixes.py). Nothing is written: the extension shows the
    change as a preview and applies it only when the developer clicks Apply.
    """
    if len(arguments) != 4 or not arguments[2].isdigit():
        print("Usage: python engine/main.py --suggest-fix <project_folder> <file_path> <line_number> <problem_type>",
              file=sys.stderr)
        return 2
    project_path = os.path.abspath(arguments[0])
    if not os.path.isdir(project_path):
        print("Not a folder: " + project_path, file=sys.stderr)
        return 2
    analysis = analyse(project_path)
    suggestion = fixes.suggest_fix(project_path, analysis, arguments[1], int(arguments[2]), arguments[3])
    print(json.dumps(suggestion, indent=2))
    return 0


def failed_result(project_path, started_at, error):
    """A result for a scan that stopped with an error, only for the history."""
    return {
        "schema_version": "1.0",
        "scan": {
            "project_path": project_path,
            "scan_mode": "code_only",
            "scan_status": "failed",
            "started_at": started_at,
            "finished_at": now_iso(),
            "files_scanned": 0,
            "files_skipped": [],
            "error_message": type(error).__name__ + ": " + str(error),
        },
        "routes": [],
        "findings": [],
        "summary": {"suspects_found": 0, "problems_confirmed": 0},
    }


def save_to_history(result):
    """Store the scan in the project's history database.

    The history must never break a scan: if it cannot be saved, the reason
    goes to standard error (the extension writes it to its output log) and
    the JSON result is printed as usual.
    """
    try:
        connection, notes = history.open_history(result["scan"]["project_path"])
    except (history.HistoryUnavailable, OSError, sqlite3.Error) as error:
        print("SecureFlow: scan not saved to history. " + str(error), file=sys.stderr)
        return
    try:
        history.save_scan(connection, result, notes)
        for note in notes:
            print("SecureFlow: " + note, file=sys.stderr)
    except (sqlite3.Error, KeyError) as error:
        print("SecureFlow: scan not saved to history. " + str(error), file=sys.stderr)
    finally:
        connection.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
