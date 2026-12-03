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
SCHEMA_VERSION = 1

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
  route_id INTEGER NOT NULL REFERENCES route(route_id) ON DELETE CASCADE,
  finding_match_key TEXT NOT NULL,
  problem_class TEXT NOT NULL CHECK (problem_class IN ('access_control','unsafe_input')),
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

        # Remember each route's new route_id by (file, line, path) so that each
        # finding can point to its route.
        route_ids = {}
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

        for finding in result["findings"]:
            connection.execute(
                "INSERT INTO finding (scan_id, route_id, finding_match_key, problem_class,"
                " problem_type, severity, finding_status, file_path, line_number, explanation)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (scan_id, route_ids[route_place(finding)], finding["finding_match_key"],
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


def route_place(item):
    """Where a route (or the route of a finding) is: file, line and URL path."""
    return (item["file_path"], item["line_number"], item["url_path"])


def project_id_for(connection, project_path, first_seen):
    """The project's row, created on its first scan."""
    row = connection.execute(
        "SELECT project_id FROM project WHERE root_path = ?", (project_path,)
    ).fetchone()
    if row:
        return row[0]
    return connection.execute(
        "INSERT INTO project (name, root_path, created_at) VALUES (?, ?, ?)",
        (os.path.basename(project_path.rstrip("/\\")) or project_path, project_path, first_seen),
    ).lastrowid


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
    rows = connection.execute(
        "SELECT scan.scan_id, scan_mode, scan_status, started_at, finished_at,"
        " suspects_found, problems_confirmed"
        " FROM scan JOIN project USING (project_id)"
        " WHERE project.root_path = ?"
        " ORDER BY started_at DESC, scan.scan_id DESC",
        (project_path,),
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
