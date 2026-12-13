"""The `--history` commands behind the "Show Scan History" panel (SRS 4.12)."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from main import scan
from schema_check import load_schema, schema_errors
from secureflow import history, history_commands

ENGINE_MAIN = Path(__file__).parent.parent / "main.py"
FIXTURES = Path(__file__).parent / "fixtures"

# A tiny app whose findings change between two scans:
# before: /a and /b open, /item/<id> open for PUT and for DELETE;
# after:  /a gets a login check (gone), /b stays open (still there),
#         /c is added (new), and the DELETE handler is removed.
APP_BEFORE = '''
from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.route("/a")
def page_a():
    return load_a()

@app.route("/b")
def page_b():
    return load_b()

@app.route("/item/<id>", methods=["PUT"])
def change_item(id):
    return update(id)

@app.route("/item/<id>", methods=["DELETE"])
def remove_item(id):
    return delete(id)
'''

APP_AFTER = '''
from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.route("/a")
@login_required
def page_a():
    return load_a()

@app.route("/b")
def page_b():
    return load_b()

@app.route("/item/<id>", methods=["PUT"])
def change_item(id):
    return update(id)

@app.route("/c")
def page_c():
    return load_c()
'''


@pytest.fixture
def project(tmp_path):
    folder = tmp_path / "small_app"
    folder.mkdir()
    (folder / "app.py").write_text(APP_BEFORE)
    return str(folder)


def save(project_path):
    connection, notes = history.open_history(project_path)
    try:
        return history.save_scan(connection, scan(project_path), notes)
    finally:
        connection.close()


def run(*args):
    """Run a history command in this process: (exit code, output dict)."""
    return history_commands.run(list(args))


def paths(findings):
    return sorted(finding["url_path"] for finding in findings)


def test_list_without_a_history_is_empty_and_creates_nothing(project):
    code, output = run("list", project)
    assert code == 0
    assert output["scans"] == []
    assert output["old_scans_past_limit"] == []
    assert not os.path.exists(os.path.join(project, ".secureflow"))


def test_list_shows_scans_newest_first_with_mode_status_and_counts(project):
    first = save(project)
    second = save(project)
    code, output = run("list", project)
    assert code == 0
    assert [row["scan_id"] for row in output["scans"]] == [second, first]
    row = output["scans"][0]
    assert row["scan_mode"] == "code_only"
    assert row["scan_status"] == "completed"
    assert row["suspects_found"] == 4
    assert output["old_scans_limit"] == 50


def test_list_names_the_scans_past_the_limit(project, monkeypatch):
    ids = [save(project) for _ in range(3)]
    monkeypatch.setattr(history_commands, "OLD_SCANS_LIMIT", 2)
    _, output = run("list", project)
    assert output["old_scans_past_limit"] == [ids[0]]
    assert len(output["scans"]) == 3  # listing never deletes


def test_show_rebuilds_the_scan_exactly_as_the_engine_printed_it(project):
    fresh = scan(project)
    connection, notes = history.open_history(project)
    scan_id = history.save_scan(connection, fresh, notes)
    connection.close()

    code, output = run("show", project, str(scan_id))
    assert code == 0
    assert output["scan_id"] == scan_id
    stored = output["result"]
    assert schema_errors(stored, load_schema()) == []
    assert stored == fresh


def test_show_keeps_skipped_files(tmp_path):
    folder = tmp_path / "broken_app"
    folder.mkdir()
    (folder / "app.py").write_text(APP_BEFORE)
    (folder / "broken.py").write_text("def oops(:\n")
    fresh = scan(str(folder))
    assert fresh["scan"]["files_skipped"]
    scan_id = save(str(folder))
    _, output = run("show", str(folder), str(scan_id))
    assert output["result"]["scan"] == fresh["scan"] | {
        "started_at": output["result"]["scan"]["started_at"],
        "finished_at": output["result"]["scan"]["finished_at"]}


def test_compare_groups_new_still_there_and_gone(project):
    before = save(project)
    Path(project, "app.py").write_text(APP_AFTER)
    after = save(project)

    code, output = run("compare", project, str(before), str(after))
    assert code == 0
    assert paths(output["new"]) == ["/c"]
    assert paths(output["still_there"]) == ["/b", "/item/<id>"]
    # /a got a login check; one of the two /item/<id> findings disappeared.
    assert paths(output["gone"]) == ["/a", "/item/<id>"]
    assert output["earlier"]["scan_id"] == before
    assert output["later"]["scan_id"] == after
    assert output["modes_differ"] is False


def test_compare_does_not_care_about_the_order_of_the_ids(project):
    before = save(project)
    Path(project, "app.py").write_text(APP_AFTER)
    after = save(project)
    assert run("compare", project, str(after), str(before)) == \
        run("compare", project, str(before), str(after))


def test_compare_warns_when_the_modes_differ(project):
    before = save(project)
    after = save(project)
    connection = history.open_existing_history(project)
    with connection:
        connection.execute("UPDATE scan SET scan_mode = 'full' WHERE scan_id = ?", (after,))
    connection.close()
    _, output = run("compare", project, str(before), str(after))
    assert output["modes_differ"] is True


def test_compare_refuses_the_same_scan_twice_and_failed_scans(project):
    good = save(project)
    connection, _ = history.open_history(project)
    failed = history.save_scan(connection, {
        "scan": {"project_path": project, "scan_mode": "code_only", "scan_status": "failed",
                 "started_at": "2026-12-13T00:00:00+00:00", "finished_at": None,
                 "files_scanned": 0, "files_skipped": [], "error_message": "boom"},
        "routes": [], "findings": [],
        "summary": {"suspects_found": 0, "problems_confirmed": 0}})
    connection.close()

    code, output = run("compare", project, str(good), str(good))
    assert (code, output["error"]["kind"]) == (1, "invalid")
    code, output = run("compare", project, str(good), str(failed))
    assert (code, output["error"]["kind"]) == (1, "invalid")
    # A failed scan can still be opened, with its error message.
    code, output = run("show", project, str(failed))
    assert code == 0
    assert output["result"]["scan"]["error_message"] == "boom"


def test_delete_removes_only_the_chosen_scans(project):
    ids = [save(project) for _ in range(3)]
    code, output = run("delete", project, str(ids[0]), str(ids[1]))
    assert code == 0
    assert output["deleted"] == [ids[0], ids[1]]
    _, listed = run("list", project)
    assert [row["scan_id"] for row in listed["scans"]] == [ids[2]]


def test_scans_of_another_project_cannot_be_shown_or_deleted(project, tmp_path):
    scan_id = save(project)
    # The same file copied into another folder: its rows belong to the first project.
    other = tmp_path / "other"
    shutil.copytree(project, other)
    for command in ("show", "delete"):
        code, output = run(command, str(other), str(scan_id))
        assert (code, output["error"]["kind"]) == (1, "not_found")
    _, listed = run("list", project)
    assert len(listed["scans"]) == 1


def test_unknown_scan_id_is_not_found(project):
    save(project)
    code, output = run("show", project, "999")
    assert (code, output["error"]["kind"]) == (1, "not_found")


def test_reading_a_damaged_file_reports_it_and_never_renames_it(project):
    os.makedirs(os.path.join(project, ".secureflow"))
    Path(history.history_path(project)).write_bytes(b"this is not a database" * 100)
    code, output = run("list", project)
    assert (code, output["error"]["kind"]) == (1, "damaged")
    assert os.path.exists(history.history_path(project))
    assert not os.path.exists(history.history_path(project) + ".damaged")


def test_start_a_new_history_renames_the_old_file_and_keeps_it(project):
    os.makedirs(os.path.join(project, ".secureflow"))
    Path(history.history_path(project)).write_bytes(b"this is not a database" * 100)
    code, output = run("new", project)
    assert code == 0
    assert output["renamed_to"] == "secureflow.db.damaged"
    assert os.path.exists(history.history_path(project) + ".damaged")
    code, output = run("list", project)
    assert (code, output["scans"]) == (0, [])


def test_a_newer_history_is_reported_as_unavailable(project):
    save(project)
    connection = history.open_existing_history(project)
    connection.execute("PRAGMA user_version = 99")
    connection.commit()
    connection.close()
    code, output = run("list", project)
    assert (code, output["error"]["kind"]) == (1, "unavailable")


def test_wrong_commands_are_invalid(project):
    for args in ([], ["list"], ["fly", project], ["show", project], ["show", project, "x"],
                 ["compare", project, "1"], ["list", project + "-missing"]):
        code, output = run(*args)
        assert (code, output["error"]["kind"]) == (1, "invalid"), args


def test_command_line_prints_json_and_exit_codes(project):
    scan_id = save(project)
    done = subprocess.run([sys.executable, str(ENGINE_MAIN), "--history", "show", project,
                           str(scan_id)], capture_output=True, text=True)
    assert done.returncode == 0
    assert json.loads(done.stdout)["scan_id"] == scan_id
    failed = subprocess.run([sys.executable, str(ENGINE_MAIN), "--history", "show", project,
                             "999"], capture_output=True, text=True)
    assert failed.returncode == 1
    assert json.loads(failed.stdout)["error"]["kind"] == "not_found"


def test_the_same_folder_spelled_differently_finds_its_scans(project, monkeypatch):
    # On Windows VS Code saves "c:\...\app" while a terminal asks for "C:\...\app".
    # Windows ignores case in paths; os.path.normcase knows that. Pretend to be
    # Windows here by making normcase lower-case the path.
    monkeypatch.setattr(history.os.path, "normcase", str.lower)
    connection, notes = history.open_history(project)
    result = scan(project)
    result["scan"]["project_path"] = project.upper()  # the spelling at save time
    scan_id = history.save_scan(connection, result, notes)
    connection.close()

    code, output = run("show", project, str(scan_id))
    assert code == 0, output
    _, listed = run("list", project)
    assert [row["scan_id"] for row in listed["scans"]] == [scan_id]
    # A second scan with the other spelling joins the same project row.
    save(project)
    connection = history.open_existing_history(project)
    assert connection.execute("SELECT count(*) FROM project").fetchone()[0] == 1
    connection.close()
