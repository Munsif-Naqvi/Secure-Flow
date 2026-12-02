"""The scan history database (secureflow/history.py, SRS 4.12)."""

import json
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

from main import scan
from secureflow import history

ENGINE_MAIN = Path(__file__).parent.parent / "main.py"
FIXTURES = Path(__file__).parent / "fixtures"
DOCS_SQL = Path(__file__).parent.parent.parent / "docs" / "05-database.sql"

ALL_TABLES = {"project", "test_setup", "test_account", "scan", "route", "finding",
              "evidence", "fix_proposal", "database_check", "report", "scan_log_entry"}


@pytest.fixture
def project(tmp_path):
    """A copy of idor_app in a temporary folder, so the database is made there."""
    folder = tmp_path / "idor_app"
    shutil.copytree(FIXTURES / "idor_app", folder)
    return str(folder)


def save(project_path):
    connection, notes = history.open_history(project_path)
    try:
        return history.save_scan(connection, scan(project_path), notes)
    finally:
        connection.close()


def open_db(project_path):
    connection = sqlite3.connect(history.history_path(project_path))
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def table_names(connection):
    rows = connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return {row[0] for row in rows}


def test_first_scan_creates_all_eleven_tables_and_the_schema_version(project):
    save(project)
    connection = open_db(project)
    assert table_names(connection) == ALL_TABLES
    assert connection.execute("PRAGMA user_version").fetchone()[0] == history.SCHEMA_VERSION


def test_schema_in_the_engine_matches_docs_05_database_sql():
    # Build one database from each copy and compare every table's columns,
    # foreign keys and full CREATE text.
    from_engine = sqlite3.connect(":memory:")
    from_engine.executescript(history.SCHEMA)
    from_docs = sqlite3.connect(":memory:")
    from_docs.executescript(DOCS_SQL.read_text(encoding="utf-8"))

    def layout(connection):
        rows = connection.execute("SELECT name, sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name").fetchall()
        return [(name, " ".join(sql.split())) for name, sql in rows]

    assert layout(from_engine) == layout(from_docs)


def test_scan_routes_findings_and_log_are_stored(project):
    result = scan(project)
    connection, notes = history.open_history(project)
    scan_id = history.save_scan(connection, result, notes)

    stored = connection.execute(
        "SELECT scan_mode, scan_status, setup_id, docker_version, suspects_found, problems_confirmed"
        " FROM scan WHERE scan_id = ?", (scan_id,)).fetchone()
    assert stored == ("code_only", "completed", None, None, len(result["findings"]), 0)

    routes = connection.execute("SELECT count(*) FROM route WHERE scan_id = ?", (scan_id,)).fetchone()[0]
    assert routes == len(result["routes"])

    findings = connection.execute(
        "SELECT finding.finding_match_key, finding.finding_status, route.url_path, finding.file_path"
        " FROM finding JOIN route USING (route_id) WHERE finding.scan_id = ?"
        " ORDER BY finding.finding_id", (scan_id,)).fetchall()
    assert findings == [(f["finding_match_key"], "unconfirmed", f["url_path"], f["file_path"])
                        for f in result["findings"]]

    logs = connection.execute("SELECT log_level FROM scan_log_entry WHERE scan_id = ?", (scan_id,)).fetchall()
    assert logs  # at least "Read N Python files" and "Found N suspects"
    connection.close()


def test_lists_are_stored_as_json_text(project):
    save(project)
    connection = open_db(project)
    methods, protections = connection.execute(
        "SELECT http_methods, protections_found FROM route LIMIT 1").fetchone()
    assert isinstance(json.loads(methods), list)
    assert isinstance(json.loads(protections), list)


def test_project_row_is_made_once_and_scans_are_listed_newest_first(project):
    first = save(project)
    second = save(project)
    connection, _ = history.open_history(project)
    assert connection.execute("SELECT count(*) FROM project").fetchone()[0] == 1
    assert [s["scan_id"] for s in history.list_scans(connection, project)] == [second, first]
    connection.close()


def test_deleting_a_scan_deletes_everything_under_it(project):
    scan_id = save(project)
    connection, _ = history.open_history(project)
    finding_id = connection.execute("SELECT finding_id FROM finding LIMIT 1").fetchone()[0]
    # Fill the FYP-2 tables too, to check the cascade reaches them.
    with connection:
        connection.execute("INSERT INTO evidence (finding_id, request_sent) VALUES (?, 'GET /x')", (finding_id,))
        connection.execute("INSERT INTO fix_proposal (finding_id, fix_rule_name, proposed_change, fix_status)"
                           " VALUES (?, 'add_login_required', '+@login_required', 'proposed')", (finding_id,))
        connection.execute("INSERT INTO database_check (scan_id, file_unchanged) VALUES (?, 1)", (scan_id,))
        connection.execute("INSERT INTO report (scan_id, report_format, saved_to_path, created_at)"
                           " VALUES (?, 'json', 'r.json', '2026-01-01T00:00:00+00:00')", (scan_id,))

    history.delete_scan(connection, scan_id)
    for table in ["scan", "route", "finding", "evidence", "fix_proposal",
                  "database_check", "report", "scan_log_entry"]:
        assert connection.execute("SELECT count(*) FROM " + table).fetchone()[0] == 0, table
    # The project itself stays.
    assert connection.execute("SELECT count(*) FROM project").fetchone()[0] == 1
    connection.close()


def test_foreign_keys_refuse_a_finding_without_its_scan(project):
    save(project)
    connection, _ = history.open_history(project)
    with pytest.raises(sqlite3.IntegrityError):
        connection.execute(
            "INSERT INTO finding (scan_id, route_id, finding_match_key, problem_class, problem_type,"
            " severity, finding_status, file_path, line_number, explanation)"
            " VALUES (999, 999, 'k', 'access_control', 'missing_login', 'High', 'unconfirmed', 'a.py', 1, 'x')")
    connection.close()


def test_test_account_has_no_password_column():
    connection = sqlite3.connect(":memory:")
    connection.executescript(history.SCHEMA)
    columns = {row[1] for row in connection.execute("PRAGMA table_info(test_account)")}
    assert columns == {"account_id", "setup_id", "account_name", "login_email", "password_key_name"}


def test_damaged_file_is_renamed_never_deleted_and_a_new_one_started(project):
    path = history.history_path(project)
    os.makedirs(os.path.dirname(path))
    garbage = b"this is not a database" * 100
    Path(path).write_bytes(garbage)

    connection, notes = history.open_history(project)
    history.save_scan(connection, scan(project), notes)
    connection.close()

    assert Path(path + ".damaged").read_bytes() == garbage  # kept as it was
    assert "damaged" in notes[0]
    assert table_names(open_db(project)) == ALL_TABLES


def test_a_second_damaged_file_does_not_overwrite_the_first(project):
    path = history.history_path(project)
    os.makedirs(os.path.dirname(path))
    Path(path + ".damaged").write_bytes(b"first")
    Path(path).write_bytes(b"second" * 100)

    connection, _ = history.open_history(project)
    connection.close()
    assert Path(path + ".damaged").read_bytes() == b"first"
    assert Path(path + ".damaged-2").read_bytes() == b"second" * 100


def test_database_from_a_newer_version_is_left_alone(project):
    save(project)
    connection = open_db(project)
    connection.execute("PRAGMA user_version = 99")
    connection.commit()
    connection.close()
    with pytest.raises(history.HistoryUnavailable):
        history.open_history(project)
    assert not os.path.exists(history.history_path(project) + ".damaged")


def test_old_scans_past_the_limit_are_named_but_not_deleted(project):
    ids = [save(project) for _ in range(4)]
    connection, _ = history.open_history(project)
    assert history.old_scans_past_limit(connection, project, limit=2) == [ids[1], ids[0]]
    assert len(history.list_scans(connection, project)) == 4  # nothing deleted
    connection.close()


def test_default_limit_is_50():
    assert history.OLD_SCANS_LIMIT == 50


def run_main(*args):
    return subprocess.run([sys.executable, str(ENGINE_MAIN), *args],
                          capture_output=True, text=True)


def test_command_line_saves_only_when_asked(project):
    plain = run_main(project)
    assert plain.returncode == 0
    assert not os.path.exists(os.path.join(project, ".secureflow"))

    saved = run_main("--save-history", project)
    assert saved.returncode == 0
    assert json.loads(saved.stdout)["schema_version"] == "1.0"  # output unchanged
    assert os.path.exists(history.history_path(project))


def test_a_history_that_cannot_be_saved_does_not_break_the_scan(project):
    # A newer-version database cannot be written: the scan still prints its result.
    save(project)
    connection = open_db(project)
    connection.execute("PRAGMA user_version = 99")
    connection.commit()
    connection.close()

    completed = run_main("--save-history", project)
    assert completed.returncode == 0
    assert json.loads(completed.stdout)["findings"]
    assert "not saved to history" in completed.stderr
