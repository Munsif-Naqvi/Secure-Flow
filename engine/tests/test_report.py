"""Report export (SRS 4.10, FYP-1 part): `--report html|json`."""

import json
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from main import failed_result, scan
from schema_check import load_schema, schema_errors
from secureflow import history, report
from secureflow.constants import SECUREFLOW_VERSION

ENGINE_MAIN = Path(__file__).parent.parent / "main.py"
PACKAGE_JSON = Path(__file__).parent.parent.parent / "extension" / "package.json"

# One open route, one SQL injection and one fixed secret.
APP = '''
from flask import Flask, request
app = Flask(__name__)
app.secret_key = "s3cr3t-value-for-tests"

@app.route("/item/<int:item_id>/delete", methods=["POST"])
def delete_item(item_id):
    return remove(item_id)

@app.route("/search")
def search():
    q = request.args.get("q", "")
    return db.execute("SELECT * FROM posts WHERE title = '" + q + "'")
'''

FIXED_NOW = datetime(2026, 12, 24, 21, 4, tzinfo=timezone.utc)


def make_project(tmp_path, source=APP):
    project = tmp_path / "blog-app"
    project.mkdir()
    (project / "app.py").write_text(source)
    return project


def save(project, result=None):
    """Scan the project (or store the given result) in its history; return the scan_id."""
    result = result or scan(str(project))
    connection, notes = history.open_history(str(project))
    try:
        return history.save_scan(connection, result, notes)
    finally:
        connection.close()


def export(*arguments, now=FIXED_NOW):
    code, output, _notes = report.export([str(argument) for argument in arguments], now=now)
    return code, output


# --- Which scan is reported --------------------------------------------------

def test_no_history_means_run_a_scan_first(tmp_path):
    project = make_project(tmp_path)
    code, output = export("html", project)
    assert code == 1
    assert output == {"error": {"kind": "no_scan", "message": "Run a scan first."}}
    assert not (project / ".secureflow").exists()  # nothing was created


def test_html_report_is_saved_in_the_reports_folder(tmp_path):
    project = make_project(tmp_path)
    scan_id = save(project)
    code, output = export("html", project)
    assert code == 0
    saved = Path(output["saved_to"])
    assert saved.parent == project / ".secureflow" / "reports"
    assert saved.name == "secureflow-report-" + FIXED_NOW.astimezone().strftime("%Y-%m-%d-%H%M") + ".html"
    assert output["scan_id"] == scan_id
    assert output["report_format"] == "html"


def test_the_report_is_recorded_in_the_report_table(tmp_path):
    project = make_project(tmp_path)
    scan_id = save(project)
    _, output = export("json", project)
    connection = sqlite3.connect(project / ".secureflow" / "secureflow.db")
    rows = connection.execute("SELECT scan_id, report_format, saved_to_path FROM report").fetchall()
    connection.close()
    assert rows == [(scan_id, "json", output["saved_to"])]


def test_latest_finished_scan_is_used_not_a_newer_failed_one(tmp_path):
    project = make_project(tmp_path)
    finished = save(project)
    save(project, failed_result(str(project), "2999-01-01T00:00:00+00:00", RuntimeError("boom")))
    _, output = export("json", project)
    assert output["scan_id"] == finished


def test_a_stored_scan_can_be_chosen_by_id(tmp_path):
    project = make_project(tmp_path)
    first = save(project)
    save(project)
    _, output = export("json", project, first)
    assert output["scan_id"] == first


def test_unknown_scan_id_and_failed_scan(tmp_path):
    project = make_project(tmp_path)
    save(project)
    failed = save(project, failed_result(str(project), "2026-01-01T00:00:00+00:00", RuntimeError("x")))
    assert export("html", project, 999)[1]["error"]["kind"] == "not_found"
    assert export("html", project, failed)[1]["error"]["kind"] == "failed_scan"


def test_wrong_commands_are_invalid(tmp_path):
    project = make_project(tmp_path)
    for arguments in (["pdf", project], ["html"], ["html", project, "abc"], ["html", project, "--to"],
                      ["html", tmp_path / "missing"]):
        code, output = export(*arguments)
        assert code == 1 and output["error"]["kind"] == "invalid", arguments


# --- Where the file goes -----------------------------------------------------

def test_a_second_report_in_the_same_minute_gets_a_new_name(tmp_path):
    project = make_project(tmp_path)
    save(project)
    first = Path(export("html", project)[1]["saved_to"])
    second = Path(export("html", project)[1]["saved_to"])
    assert first.exists() and second.exists()
    assert second.name == first.stem + "-2.html"


def test_another_folder_can_be_chosen(tmp_path):
    project = make_project(tmp_path)
    save(project)
    elsewhere = tmp_path / "shared" / "reports"
    _, output = export("html", project, "--to", elsewhere)
    assert Path(output["saved_to"]).parent == elsewhere


def test_a_folder_that_cannot_be_written_asks_for_another_location(tmp_path):
    project = make_project(tmp_path)
    save(project)
    not_a_folder = tmp_path / "a_file.txt"
    not_a_folder.write_text("x")
    code, output = export("html", project, "--to", not_a_folder)
    assert code == 1
    assert output["error"]["kind"] == "cannot_write"
    assert output["error"]["message"].startswith("Could not save the report. Choose another location.")


# --- What is inside ----------------------------------------------------------

def test_json_report_holds_the_scan_in_the_findings_format(tmp_path):
    project = make_project(tmp_path)
    save(project)
    _, output = export("json", project)
    data = json.loads(Path(output["saved_to"]).read_text())
    header = data.pop("report")
    assert schema_errors(data, load_schema()) == []
    assert header["secureflow_version"] == SECUREFLOW_VERSION
    assert header["project_name"] == "blog-app"
    assert "Unconfirmed" in header["note"]
    types = {finding["problem_type"] for finding in data["findings"]}
    assert types == {"missing_login", "sql_injection", "hardcoded_secret"}
    assert set(header["fix_advice"]) == types


def test_html_report_lists_every_finding_with_its_route_and_advice(tmp_path):
    project = make_project(tmp_path)
    save(project)
    _, output = export("html", project)
    page = Path(output["saved_to"]).read_text()
    assert "<title>SecureFlow report: blog-app</title>" in page
    assert "<b>Unconfirmed</b>" in page
    # The route path is escaped, so <int:item_id> shows as text.
    assert "POST /item/&lt;int:item_id&gt;/delete" in page
    assert "GET /search" in page
    assert "(no route)" in page  # the hardcoded secret
    assert "Never build SQL text from visitor values." in page
    assert "<script" not in page
    # The secret value itself never reaches a report.
    assert "s3cr3t-value-for-tests" not in page


def test_an_empty_scan_says_nothing_was_found(tmp_path):
    project = make_project(tmp_path, "x = 1\n")
    save(project)
    page = Path(export("html", project)[1]["saved_to"]).read_text()
    assert "No suspects found. This does not prove the app is safe." in page


# --- Masking and cutting (RPT-5) ---------------------------------------------

def test_emails_tokens_keys_and_passwords_are_masked():
    assert report.mask("contact admin@example.com now") == "contact [hidden email] now"
    assert report.mask("key AKIAABCDEFGHIJKLMNOP") == "key [hidden key]"
    assert report.mask("token 9f8e7d6c5b4a39281706f5e4d3c2b1a0") == "token [hidden token]"
    assert report.mask("db_password=hunter2 and more") == "db_password=[hidden] and more"
    assert report.mask("API_TOKEN = abc123") == "API_TOKEN=[hidden]"


def test_normal_text_is_left_alone():
    for text in ["/post/delete/<int:post_id>", "app/routes/admin_users.py", "secureflow-report-2026-12-24-2104",
                 "This route (GET /users) has no login check.", "app.secret_key is set to a fixed string."]:
        assert report.mask(text) == text


def test_long_values_are_cut_but_explanations_are_kept_whole():
    long_path = "a/" * 150 + "app.py"
    result = {"findings": [{"file_path": long_path, "explanation": "word " * 100}]}
    safe = report.safe_result(result)
    assert safe["findings"][0]["file_path"] == long_path[:200] + "... (cut)"
    assert safe["findings"][0]["explanation"] == "word " * 100


# --- The command line ----------------------------------------------------------

def test_engine_command_line_prints_where_the_report_went(tmp_path):
    project = make_project(tmp_path)
    save(project)
    completed = subprocess.run([sys.executable, str(ENGINE_MAIN), "--report", "html", str(project)],
                               capture_output=True, text=True)
    assert completed.returncode == 0
    assert Path(json.loads(completed.stdout)["saved_to"]).is_file()


def test_engine_version_matches_the_extension():
    assert json.loads(PACKAGE_JSON.read_text())["version"] == SECUREFLOW_VERSION
