"""The `--history` commands the VS Code extension runs to show the scan history.

    python engine/main.py --history list    <project_folder>
    python engine/main.py --history show    <project_folder> <scan_id>
    python engine/main.py --history compare <project_folder> <scan_id> <scan_id>
    python engine/main.py --history delete  <project_folder> <scan_id> [<scan_id> ...]
    python engine/main.py --history new     <project_folder>

Each command prints one JSON object on standard output, like a scan does, so
the extension reads the database through the engine and needs no SQLite
package of its own. When something goes wrong it prints
{"error": {"kind": ..., "message": ...}} and exits with code 1. The kinds:
  damaged      the file cannot be read; the panel offers "Start a new history"
  unavailable  the file is locked or was made by a newer SecureFlow
  not_found    no stored scan of this project has that id
  invalid      the command itself is wrong (for example two equal ids)

Only `delete` (after the developer confirmed) and `new` (the "Start a new
history" button) change the file. `list`, `show` and `compare` only read, and
they never create a history file or rename a damaged one.
"""

import json
import os
import sqlite3

from secureflow import history
from secureflow.constants import OLD_SCANS_LIMIT

USAGE = (
    "Usage: python engine/main.py --history list|show|compare|delete|new"
    " <project_folder> [scan_id ...]"
)

# How many scan ids each command takes: (at least, at most). None = no limit.
ID_COUNTS = {"list": (0, 0), "show": (1, 1), "compare": (2, 2), "delete": (1, None), "new": (0, 0)}


class CommandError(Exception):
    def __init__(self, kind, message):
        super().__init__(message)
        self.kind = kind


def run(arguments):
    """Run one history command. Returns (exit code, dict to print as JSON)."""
    try:
        return 0, answer(arguments)
    except CommandError as error:
        return 1, error_output(error.kind, str(error))
    except history.HistoryDamaged as error:
        return 1, error_output("damaged", str(error))
    except history.HistoryUnavailable as error:
        return 1, error_output("unavailable", str(error))
    except history.ScanNotFound as error:
        return 1, error_output("not_found", str(error))
    except ValueError as error:
        return 1, error_output("invalid", str(error))
    except sqlite3.OperationalError as error:
        return 1, error_output("unavailable", "Scan history could not be opened: " + str(error))
    except sqlite3.DatabaseError as error:
        return 1, error_output("damaged", "Scan history could not be opened: " + str(error))


def answer(arguments):
    if len(arguments) < 2 or arguments[0] not in ID_COUNTS:
        raise CommandError("invalid", USAGE)
    command, folder, ids = arguments[0], arguments[1], arguments[2:]
    project_path = os.path.abspath(folder)
    if not os.path.isdir(project_path):
        raise CommandError("invalid", "Not a folder: " + project_path)
    at_least, at_most = ID_COUNTS[command]
    if len(ids) < at_least or (at_most is not None and len(ids) > at_most):
        raise CommandError("invalid", USAGE)
    try:
        scan_ids = [int(scan_id) for scan_id in ids]
    except ValueError:
        raise CommandError("invalid", "A scan id is a whole number.") from None

    if command == "new":
        renamed_to = history.start_new_history(project_path)
        return {"project_path": project_path, "renamed_to": renamed_to}

    connection = history.open_existing_history(project_path)
    if connection is None:
        # No history yet: an empty list, and no stored scan to show.
        if command == "list":
            return list_output(project_path, [])
        raise history.ScanNotFound("This project has no stored scans yet.")
    try:
        if command == "list":
            return list_output(project_path, history.list_scans(connection, project_path))
        if command == "show":
            return {"scan_id": scan_ids[0],
                    "result": history.stored_scan(connection, project_path, scan_ids[0])}
        if command == "compare":
            return history.compare_scans(connection, project_path, scan_ids[0], scan_ids[1])
        history.delete_scans(connection, project_path, scan_ids)
        return {"deleted": scan_ids}
    finally:
        connection.close()


def list_output(project_path, scans):
    """The scans newest first (HIST-3), and which ones are past the 50-scan limit."""
    return {
        "project_path": project_path,
        "scans": scans,
        "old_scans_limit": OLD_SCANS_LIMIT,
        # The panel offers to delete these when it opens; never done without a yes.
        "old_scans_past_limit": [scan["scan_id"] for scan in scans[OLD_SCANS_LIMIT:]],
    }


def error_output(kind, message):
    return {"error": {"kind": kind, "message": message}}


def main(arguments):
    code, output = run(arguments)
    print(json.dumps(output, indent=2))
    return code
