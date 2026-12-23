"""SecureFlow's own scan history database (SRS 4.12, Appendix B.4 and B.5).

Every scan of a project is stored in one local SQLite file inside that
project: <project>/.secureflow/secureflow.db. It uses Python's built-in
sqlite3 module, so the engine stays standard library only, and nothing is
ever sent anywhere (HIST-13).

What this file does:
- creates the database with all eleven tables on the first scan (HIST-12),
  including the ones only FYP-2 fills (test setup, evidence, fixes, ...);
- turns foreign keys on, so deleting a scan also deletes everything stored
  under it and no finding is left without its scan (HIST-9, HIST-10);
- stores one scan result (the engine's JSON as a dict) with its routes,
  findings and log lines (HIST-2);
- if the file is damaged, renames it to "secureflow.db.damaged" and starts a
  new one; the old file is never deleted (HIST-11);
- lists scans newest first, deletes a scan, and names the old scans past the
  limit in constants.OLD_SCANS_LIMIT. It never deletes scans by itself: the
  extension offers it and the developer decides.

The database never stores passwords: a test account keeps only the name of
its entry in VS Code's secret storage (password_key_name).
"""

import json
import os
import sqlite3
from datetime import datetime, timezone

from secureflow.constants import OLD_SCANS_LIMIT

# Where the database lives, relative to the scanned project.
HISTORY_FOLDER = ".secureflow"
HISTORY_FILE = "secureflow.db"

# Stored in the file (PRAGMA user_version) so a later SecureFlow can tell which
# layout it has and upgrade it (HIST-12). Raise it when the tables change.
SCHEMA_VERSION = 2
# Version history:
#   1  first layout.
#   2  finding.route_id may be empty (an exposed_secret finding belongs to no
#      route) and problem_class also allows 'exposed_secret'.

# The eleven tables of the ERD (Appendix B.4), field by field from the data
# dictionary (B.5). Dates are ISO text, true/false is 0/1. Keep this the same
# as docs/05-database.sql; a test checks that they match.
SCHEMA = """
CREATE TABLE project (
  project_id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  root_path TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);
CREATE TABLE test_setup (
  setup_id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES project(project_id) ON DELETE CASCADE,
  login_url TEXT,
  login_type TEXT CHECK (login_type IN ('cookie','token','api_key')),
  token_location TEXT,
  token_header_format TEXT,
  app_database_path TEXT,
  use_database_copy INTEGER NOT NULL DEFAULT 1 CHECK (use_database_copy IN (0,1)),
  env_file_path TEXT,
  folders_to_skip TEXT,
  last_saved_at TEXT
);
CREATE TABLE test_account (
  account_id INTEGER PRIMARY KEY,
  setup_id INTEGER NOT NULL REFERENCES test_setup(setup_id) ON DELETE CASCADE,
  account_name TEXT NOT NULL,
  login_email TEXT NOT NULL,
  password_key_name TEXT NOT NULL
);
CREATE TABLE scan (
  scan_id INTEGER PRIMARY KEY,
  project_id INTEGER NOT NULL REFERENCES project(project_id) ON DELETE CASCADE,
  setup_id INTEGER REFERENCES test_setup(setup_id) ON DELETE SET NULL,
  scan_mode TEXT NOT NULL CHECK (scan_mode IN ('full','code_only')),
  scan_status TEXT NOT NULL CHECK (scan_status IN ('completed','cancelled','failed')),
  started_at TEXT NOT NULL,
  finished_at TEXT,
  docker_version TEXT,
  suspects_found INTEGER NOT NULL DEFAULT 0,
  problems_confirmed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE route (
  route_id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  url_path TEXT NOT NULL,
  http_methods TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line_number INTEGER NOT NULL,
  protections_found TEXT
);
CREATE TABLE finding (
  finding_id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  route_id INTEGER REFERENCES route(route_id) ON DELETE CASCADE,
  finding_match_key TEXT NOT NULL,
  problem_class TEXT NOT NULL CHECK (problem_class IN ('access_control','unsafe_input','exposed_secret')),
  problem_type TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('High','Medium','Low')),
  finding_status TEXT NOT NULL CHECK (finding_status IN ('suspect','unconfirmed','confirmed','discarded','unclear','fixed')),
  file_path TEXT NOT NULL,
  line_number INTEGER NOT NULL,
  explanation TEXT NOT NULL
);
CREATE INDEX idx_finding_match ON finding(finding_match_key);
CREATE TABLE evidence (
  evidence_id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL UNIQUE REFERENCES finding(finding_id) ON DELETE CASCADE,
  request_sent TEXT,
  response_received TEXT,
  database_change_seen TEXT
);
CREATE TABLE fix_proposal (
  fix_id INTEGER PRIMARY KEY,
  finding_id INTEGER NOT NULL REFERENCES finding(finding_id) ON DELETE CASCADE,
  fix_rule_name TEXT NOT NULL,
  proposed_change TEXT NOT NULL,
  fix_status TEXT NOT NULL CHECK (fix_status IN ('proposed','applied','cancelled','undone')),
  applied_at TEXT,
  retest_result TEXT CHECK (retest_result IN ('passed','failed','not_run'))
);
CREATE TABLE database_check (
  check_id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL UNIQUE REFERENCES scan(scan_id) ON DELETE CASCADE,
  file_hash_before TEXT,
  file_hash_after TEXT,
  file_unchanged INTEGER CHECK (file_unchanged IN (0,1)),
  file_size_bytes INTEGER
);
CREATE TABLE report (
  report_id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  report_format TEXT NOT NULL CHECK (report_format IN ('html','json')),
  saved_to_path TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE TABLE scan_log_entry (
  log_id INTEGER PRIMARY KEY,
  scan_id INTEGER NOT NULL REFERENCES scan(scan_id) ON DELETE CASCADE,
  logged_at TEXT NOT NULL,
  log_level TEXT NOT NULL CHECK (log_level IN ('info','warning','error')),
  scan_step TEXT,
  log_message TEXT NOT NULL
);
"""


class HistoryUnavailable(Exception):
    """The history database cannot be used right now (locked, or made by a newer SecureFlow).

    The file is left exactly as it is. The scan result is still printed; it
    is only not stored.
    """


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def history_path(project_path):
    """<project>/.secureflow/secureflow.db"""
    return os.path.join(project_path, HISTORY_FOLDER, HISTORY_FILE)


def open_history(project_path):
    """Open (or create) the project's history database.

    Returns (connection, notes). `notes` lists anything the developer should
    hear about, for example that a damaged file was renamed.
    Raises HistoryUnavailable when the file is locked or too new.
    """
    path = history_path(project_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    notes = []

    try:
        connection = connect_and_prepare(path)
    except sqlite3.OperationalError as error:
        # "database is locked" and similar: another program has it open. Wait
        # for the next scan; never rename a file that is only busy.
        raise HistoryUnavailable("Scan history could not be opened: " + str(error)) from error
    except sqlite3.DatabaseError:
        # The file is not a readable SQLite database: put it aside, start fresh.
        renamed_to = put_aside_damaged_file(path)
        notes.append("The scan history file was damaged. It was renamed to "
                     + os.path.basename(renamed_to) + " and a new history was started.")
        connection = connect_and_prepare(path)
    return connection, notes


def connect_and_prepare(path):
    """Connect, check the file and create the tables when the file is new."""
    connection = sqlite3.connect(path, timeout=5)
    try:
        # Foreign keys are off by default in SQLite and must be turned on for
        # every connection (HIST-10).
        connection.execute("PRAGMA foreign_keys = ON")
        check = connection.execute("PRAGMA quick_check").fetchone()[0]
        if check != "ok":
            raise sqlite3.DatabaseError("quick_check: " + check)
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version == 0:
            create_tables(connection)
        elif version < SCHEMA_VERSION:
            upgrade_tables(connection, version)
        elif version > SCHEMA_VERSION:
            raise HistoryUnavailable(
                "Scan history was made by a newer SecureFlow (version " + str(version) + ")."
            )
        return connection
    except BaseException:
        connection.close()
        raise


def create_tables(connection):
    """Create all eleven tables in a new, empty file and store the schema version."""
    tables = connection.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]
    if tables:
        # Version 0 but tables exist: not a file we made. Treat it as damaged
        # rather than write into someone else's database.
        raise sqlite3.DatabaseError("unknown database layout")
    connection.executescript(SCHEMA)
    connection.execute("PRAGMA user_version = " + str(SCHEMA_VERSION))
    connection.commit()


def upgrade_tables(connection, version):
    """Bring a file made by an older SecureFlow up to SCHEMA_VERSION, keeping every scan."""
    if version == 1:
        # SQLite cannot change a column's NOT NULL or CHECK in place, so the
        # finding table is rebuilt: make the new one, copy the rows, swap.
        # Foreign keys are switched off while swapping so that dropping the
        # old table does not delete the evidence and fix rows that point to it.
        connection.execute("PRAGMA foreign_keys = OFF")
        try:
            with connection:
                # Order matters (SQLite's own advice): new table first, then
                # drop the old one, then rename the new one. Renaming the old
                # table instead would make evidence and fix_proposal point to it.
                connection.execute(
                    finding_table_sql().replace("CREATE TABLE finding (",
                                                "CREATE TABLE finding_v2 ("))
                connection.execute("INSERT INTO finding_v2 SELECT * FROM finding")
                connection.execute("DROP TABLE finding")  # also drops its index
                connection.execute("ALTER TABLE finding_v2 RENAME TO finding")
                connection.execute(
                    "CREATE INDEX idx_finding_match ON finding(finding_match_key)")
                connection.execute("PRAGMA user_version = 2")
        finally:
            connection.execute("PRAGMA foreign_keys = ON")


def finding_table_sql():
    """The CREATE TABLE text of the finding table, taken from SCHEMA."""
    start = SCHEMA.index("CREATE TABLE finding (")
    return SCHEMA[start:SCHEMA.index(");", start) + 1]


def put_aside_damaged_file(path):
    """Rename a damaged file to <name>.damaged (or .damaged-2, -3, ... if taken).

    The old file is never deleted (HIST-11), so its data can still be rescued.
    """
    target = path + ".damaged"
    number = 2
    while os.path.exists(target):
        target = path + ".damaged-" + str(number)
        number += 1
    os.rename(path, target)
    # SQLite may keep a rollback journal next to the file; it belongs to the
    # damaged file, so it moves with it.
    if os.path.exists(path + "-journal"):
        os.rename(path + "-journal", target + "-journal")
    return target


def save_scan(connection, result, notes=()):
    """Store one scan result (the engine's output dict). Returns the new scan_id.

    Everything is written in one transaction: either the whole scan is
    stored, or (on any error) nothing is.
    """
    scan = result["scan"]
    with connection:  # commits at the end, or rolls back on an error
        project_id = project_id_for(connection, scan["project_path"], scan["started_at"])
        scan_id = connection.execute(
            "INSERT INTO scan (project_id, setup_id, scan_mode, scan_status, started_at,"
            " finished_at, docker_version, suspects_found, problems_confirmed)"
            " VALUES (?, NULL, ?, ?, ?, ?, NULL, ?, ?)",
            (project_id, scan["scan_mode"], scan["scan_status"], scan["started_at"],
             scan.get("finished_at"), result["summary"]["suspects_found"],
             result["summary"]["problems_confirmed"]),
        ).lastrowid

        # Remember each route's new route_id so that each finding can point
        # to its route (see route_id_for).
        route_ids = {}
        stored_routes = []
        for route in result["routes"]:
            route_id = connection.execute(
                "INSERT INTO route (scan_id, url_path, http_methods, file_path, line_number,"
                " protections_found) VALUES (?, ?, ?, ?, ?, ?)",
                (scan_id, route["url_path"], json.dumps(route["http_methods"]),
                 route["file_path"], route["line_number"],
                 json.dumps(route["protections_found"])),
            ).lastrowid
            # Several routes can share a place (one MethodView class answering
            # GET and POST). Findings do not say their method, so the first
            # route at that place is used.
            route_ids.setdefault(route_place(route), route_id)
            stored_routes.append((route, route_id))

        for finding in result["findings"]:
            connection.execute(
                "INSERT INTO finding (scan_id, route_id, finding_match_key, problem_class,"
                " problem_type, severity, finding_status, file_path, line_number, explanation)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, route_id_for(finding, route_ids, stored_routes), finding["finding_match_key"],
                 finding["problem_class"], finding["problem_type"], finding["severity"],
                 finding["finding_status"], finding["file_path"], finding["line_number"],
                 finding["explanation"]),
            )

        for level, step, message in log_lines(result, notes):
            connection.execute(
                "INSERT INTO scan_log_entry (scan_id, logged_at, log_level, scan_step, log_message)"
                " VALUES (?, ?, ?, ?, ?)",
                (scan_id, scan.get("finished_at") or scan["started_at"], level, step, message),
            )
    return scan_id


def route_id_for(finding, route_ids, stored_routes):
    """The route_id a finding belongs to, or None when it belongs to no route.

    - Access control findings sit on the route's own line: exact match on
      file, line and path.
    - Unsafe input findings sit on the line of the risky call inside the
      handler, so the line differs: the route in the same file with the same
      path whose line is the closest one above the finding.
    - Exposed secret findings have url_path "" and belong to no route (None).
    """
    if finding["url_path"] == "":
        return None
    exact = route_ids.get(route_place(finding))
    if exact is not None:
        return exact
    best_line, best_id = None, None
    for route, route_id in stored_routes:
        if (route["file_path"] == finding["file_path"]
                and route["url_path"] == finding["url_path"]
                and route["line_number"] <= finding["line_number"]
                and (best_line is None or route["line_number"] > best_line)):
            best_line, best_id = route["line_number"], route_id
    # No route found: store the finding without a route rather than lose it.
    return best_id


def route_place(item):
    """Where a route (or the route of a finding) is: file, line and URL path."""
    return (item["file_path"], item["line_number"], item["url_path"])


def project_id_for(connection, project_path, first_seen):
    """The project's row, created on its first scan."""
    ids = project_ids(connection, project_path)
    if ids:
        return ids[0]
    return connection.execute(
        "INSERT INTO project (name, root_path, created_at) VALUES (?, ?, ?)",
        (os.path.basename(project_path.rstrip("/\\")) or project_path, project_path, first_seen),
    ).lastrowid


def project_ids(connection, project_path):
    """The project rows stored for this folder, however its path was spelled.

    The same folder can reach the engine spelled in different ways. On Windows
    VS Code passes "c:\\Users\\..." (small drive letter) while a terminal gives
    "C:\\Users\\...", and Windows paths ignore upper and lower case. So paths
    are compared after os.path.normcase and normpath, which do nothing on
    macOS and Linux, where case matters.
    """
    wanted = same_folder_key(project_path)
    return [project_id for project_id, root_path
            in connection.execute("SELECT project_id, root_path FROM project ORDER BY project_id")
            if same_folder_key(root_path) == wanted]


def same_folder_key(path):
    return os.path.normcase(os.path.normpath(path))


def log_lines(result, notes):
    """The scan log as (level, step, message) lines, built from the result."""
    scan = result["scan"]
    lines = [(level_for_note(note), "Opening scan history", note) for note in notes]
    lines.append(("info", "Reading code", "Read " + str(scan["files_scanned"]) + " Python files."))
    for skipped in scan["files_skipped"]:
        lines.append(("warning", "Reading code",
                      "Skipped " + skipped["file_path"] + ": " + skipped["reason"]))
    if scan["scan_status"] == "failed":
        lines.append(("error", "Finding suspects", scan.get("error_message", "The scan failed.")))
    else:
        lines.append(("info", "Finding suspects",
                      "Found " + str(len(result["routes"])) + " routes and "
                      + str(result["summary"]["suspects_found"]) + " suspects."))
    return lines


def level_for_note(note):
    return "warning" if "damaged" in note else "info"


def list_scans(connection, project_path):
    """The project's stored scans, newest first, as dicts (HIST-3)."""
    ids = project_ids(connection, project_path)
    rows = connection.execute(
        "SELECT scan_id, scan_mode, scan_status, started_at, finished_at,"
        " suspects_found, problems_confirmed FROM scan"
        " WHERE project_id IN (" + ",".join("?" * len(ids)) + ")"
        " ORDER BY started_at DESC, scan_id DESC",
        ids,
    ).fetchall()
    names = ["scan_id", "scan_mode", "scan_status", "started_at", "finished_at",
             "suspects_found", "problems_confirmed"]
    return [dict(zip(names, row)) for row in rows]


def delete_scan(connection, scan_id):
    """Delete one scan and, through ON DELETE CASCADE, everything under it (HIST-9).

    Only call this after the developer confirmed it.
    """
    with connection:
        connection.execute("DELETE FROM scan WHERE scan_id = ?", (scan_id,))


def old_scans_past_limit(connection, project_path, limit=OLD_SCANS_LIMIT):
    """The scan_ids that are older than the newest `limit` scans.

    The engine never deletes them. The extension can offer to delete these,
    and does so only if the developer says yes.
    """
    return [scan["scan_id"] for scan in list_scans(connection, project_path)[limit:]]


# ---------------------------------------------------------------------------
# Reading the history for the "Show Scan History" panel (HIST-1, 3, 4, 6, 9).
# The extension runs `main.py --history ...` and these functions answer.
# ---------------------------------------------------------------------------


class HistoryDamaged(Exception):
    """The history file exists but cannot be read as our database.

    Reading never renames the file. The panel shows "Scan history could not be
    opened." and the developer chooses "Start a new history" (start_new_history).
    """


class ScanNotFound(Exception):
    """No stored scan of this project has that scan_id."""


def open_existing_history(project_path):
    """Open the project's history only to read it (or delete a scan).

    Returns None when the project has no history file yet. Unlike
    open_history, this never creates a file and never renames a damaged one.
    Raises HistoryUnavailable (locked, or too new) or HistoryDamaged.
    """
    path = history_path(project_path)
    if not os.path.isfile(path):
        return None
    connection = sqlite3.connect(path, timeout=5)
    try:
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise HistoryDamaged("Scan history could not be opened: the file is damaged.")
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise HistoryUnavailable(
                "Scan history was made by a newer SecureFlow (version " + str(version) + ")."
            )
        if version == 0:
            # An empty file (no tables) is just an empty history. Anything else
            # with version 0 is not a file we made.
            if connection.execute("SELECT count(*) FROM sqlite_master").fetchone()[0]:
                raise HistoryDamaged("Scan history could not be opened: unknown file layout.")
            connection.close()
            return None
        return connection
    except sqlite3.OperationalError as error:
        connection.close()
        raise HistoryUnavailable("Scan history could not be opened: " + str(error)) from error
    except sqlite3.DatabaseError as error:
        connection.close()
        raise HistoryDamaged("Scan history could not be opened: " + str(error)) from error
    except BaseException:
        connection.close()
        raise


def start_new_history(project_path):
    """The "Start a new history" button: put the old file aside and start an empty one.

    The old file is renamed (secureflow.db.damaged, -2, ...), never deleted
    (HIST-11). Returns the name it was renamed to, or None if there was no file.
    """
    path = history_path(project_path)
    renamed_to = put_aside_damaged_file(path) if os.path.exists(path) else None
    os.makedirs(os.path.dirname(path), exist_ok=True)
    connect_and_prepare(path).close()
    return os.path.basename(renamed_to) if renamed_to else None


def stored_scan(connection, project_path, scan_id):
    """One stored scan of this project, rebuilt in the engine's JSON format (HIST-4).

    The result has the same shape as a fresh scan (docs/04-findings.schema.json),
    so the extension's results view can show it unchanged. Two values are not
    columns of the scan table, so they are read back from the scan's log lines,
    which save_scan writes from the result: the number of files read, and the
    files that were skipped.
    """
    row = connection.execute(
        "SELECT scan_mode, scan_status, started_at, finished_at, suspects_found,"
        " problems_confirmed, project_id FROM scan WHERE scan_id = ?",
        (scan_id,),
    ).fetchone()
    if row is None or row[6] not in project_ids(connection, project_path):
        raise ScanNotFound("No stored scan " + str(scan_id) + " for this project.")
    mode, status, started_at, finished_at, suspects, confirmed, _ = row

    files_scanned, files_skipped, error_message = 0, [], None
    for step, message in connection.execute(
        "SELECT scan_step, log_message FROM scan_log_entry WHERE scan_id = ? ORDER BY log_id",
        (scan_id,),
    ):
        if message.startswith("Read ") and message.endswith(" Python files."):
            files_scanned = int(message[len("Read "):-len(" Python files.")])
        elif step == "Reading code" and message.startswith("Skipped ") and ": " in message:
            file_path, reason = message[len("Skipped "):].split(": ", 1)
            files_skipped.append({"file_path": file_path, "reason": reason})
        elif status == "failed" and step == "Finding suspects":
            error_message = message

    scan = {
        "project_path": project_path,
        "scan_mode": mode,
        "scan_status": status,
        "started_at": started_at,
        "finished_at": finished_at,
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
    }
    if error_message:
        scan["error_message"] = error_message

    routes = [
        {"url_path": url_path, "http_methods": json.loads(methods), "file_path": file_path,
         "line_number": line, "protections_found": json.loads(protections or "[]")}
        for url_path, methods, file_path, line, protections in connection.execute(
            "SELECT url_path, http_methods, file_path, line_number, protections_found"
            " FROM route WHERE scan_id = ? ORDER BY route_id", (scan_id,))
    ]
    return {
        "schema_version": "1.0",
        "scan": scan,
        "routes": routes,
        "findings": stored_findings(connection, scan_id),
        "summary": {"suspects_found": suspects, "problems_confirmed": confirmed},
    }


def stored_findings(connection, scan_id):
    """The findings of one stored scan, in the engine's JSON format, in code order."""
    rows = connection.execute(
        "SELECT finding_match_key, problem_class, problem_type, severity, finding_status,"
        " COALESCE(route.url_path, ''), finding.file_path, finding.line_number, explanation"
        " FROM finding LEFT JOIN route USING (route_id)"
        " WHERE finding.scan_id = ? ORDER BY finding.file_path, finding.line_number,"
        " finding.finding_id",
        (scan_id,),
    ).fetchall()
    names = ["finding_match_key", "problem_class", "problem_type", "severity",
             "finding_status", "url_path", "file_path", "line_number", "explanation"]
    return [dict(zip(names, row)) for row in rows]


def compare_scans(connection, project_path, first_id, second_id):
    """Compare two stored scans: new, still there and gone (HIST-6, HIST-8).

    The two ids can be given in any order; the scan that started first is the
    earlier one. Findings are matched by finding_match_key, which is built from
    the route path, the problem type and the file (HIST-5), so a route that
    changes from "missing login" to "missing role check" counts as one finding
    gone and one new. A key is not unique within one scan
    (PUT and DELETE on the same path share it), so matching counts: if the
    earlier scan had a key twice and the later one once, one is still there
    and one is gone.
    """
    if first_id == second_id:
        raise ValueError("Choose two different scans to compare.")
    scans = {scan["scan_id"]: scan for scan in list_scans(connection, project_path)}
    for scan_id in (first_id, second_id):
        if scan_id not in scans:
            raise ScanNotFound("No stored scan " + str(scan_id) + " for this project.")
        if scans[scan_id]["scan_status"] == "failed":
            raise ValueError("A failed scan has no results to compare.")
    # list_scans is newest first, so the id found later in its order is the earlier scan.
    order = list(scans)
    earlier, later = sorted((first_id, second_id), key=order.index, reverse=True)

    new, still_there, gone = [], [], []
    waiting = {}  # finding_match_key -> earlier findings not matched yet, in code order
    for finding in stored_findings(connection, earlier):
        waiting.setdefault(finding["finding_match_key"], []).append(finding)
    for finding in stored_findings(connection, later):
        matches = waiting.get(finding["finding_match_key"])
        if matches:
            matches.pop(0)
            still_there.append(finding)  # shown with its place in the later scan
        else:
            new.append(finding)
    for leftovers in waiting.values():
        gone.extend(leftovers)
    gone.sort(key=lambda finding: (finding["file_path"], finding["line_number"]))

    return {
        "earlier": scans[earlier],
        "later": scans[later],
        # HIST-8: code-only findings are Unconfirmed, full-scan ones may be
        # confirmed, so comparing the two needs a warning.
        "modes_differ": scans[earlier]["scan_mode"] != scans[later]["scan_mode"],
        "new": new,
        "still_there": still_there,
        "gone": gone,
    }


def delete_scans(connection, project_path, scan_ids):
    """Delete the given scans of this project, all in one go (HIST-9).

    Every id must belong to this project, otherwise nothing is deleted.
    Only call this after the developer confirmed it.
    """
    own = {scan["scan_id"] for scan in list_scans(connection, project_path)}
    missing = [scan_id for scan_id in scan_ids if scan_id not in own]
    if missing:
        raise ScanNotFound("No stored scan " + str(missing[0]) + " for this project.")
    with connection:
        for scan_id in scan_ids:
            connection.execute("DELETE FROM scan WHERE scan_id = ?", (scan_id,))
