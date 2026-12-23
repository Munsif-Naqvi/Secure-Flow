"""The path_traversal rule (unsafe input).

fixtures/path_app has one route per case; the comment above each route says
whether it should be flagged and why. A few more cases are written to a
temporary folder below.
"""

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

RESULT = run_engine(FIXTURES / "path_app")
PATH_TRAV = {f["url_path"]: f for f in RESULT["findings"] if f["problem_type"] == "path_traversal"}


def path_findings(tmp_path, code):
    """Write `code` as app.py in a temporary folder, scan it, return the path_traversal findings."""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    result = run_engine(tmp_path)
    return [f for f in result["findings"] if f["problem_type"] == "path_traversal"]


def path_urls(tmp_path, code):
    return sorted(f["url_path"] for f in path_findings(tmp_path, code))


HEADER = '''
import os
from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import safe_join, secure_filename
app = Flask(__name__)
'''


def route(body, path="/x"):
    lines = "\n".join("    " + line for line in body.strip("\n").split("\n"))
    return HEADER + '\n@app.route("' + path + '")\ndef view():\n' + lines + "\n"


# --- the sample app -------------------------------------------------------

def test_exactly_the_unsafe_routes_are_flagged():
    assert sorted(PATH_TRAV) == [
        "/delete/remove",
        "/download/send",
        "/files/<path:subpath>",
        "/read/joined",
        "/read/open",
    ]


def test_safe_paths_are_not_flagged():
    for path in [
        "/safe/secure_filename",
        "/safe/basename",
        "/safe/safe_join",
        "/safe/int_id",
        "/safe/fixed",
    ]:
        assert path not in PATH_TRAV, path


def test_finding_fields_and_explanation():
    finding = PATH_TRAV["/read/open"]
    assert finding["problem_class"] == "unsafe_input"
    assert finding["severity"] == "High"
    assert finding["finding_status"] == "unconfirmed"
    assert finding["file_path"] == "app.py"
    assert finding["line_number"] == 17
    assert "(file from the query string)" in finding["explanation"]
    assert "has not been tested live" in finding["explanation"]


def test_output_follows_the_schema():
    assert schema_errors(RESULT, load_schema()) == []


# --- more cases, written to a temporary folder ----------------------------

def test_send_from_directory_checks_second_argument(tmp_path):
    code = HEADER + '''
@app.route("/unsafe")
def unsafe():
    fn = request.args.get("fn")
    return send_from_directory("/var/uploads", fn)

@app.route("/safe")
def safe():
    fn = secure_filename(request.args.get("fn"))
    return send_from_directory("/var/uploads", fn)
'''
    assert path_urls(tmp_path, code) == ["/unsafe"]


def test_strip_does_not_clean_file_path(tmp_path):
    code = route('''
fn = request.args.get("fn").strip()
return send_file(fn)
''')
    assert path_urls(tmp_path, code) == ["/x"]


def test_reassignment_with_basename_clears_taint(tmp_path):
    code = route('''
fn = request.args.get("fn")
fn = os.path.basename(fn)
return send_file(os.path.join("/var/data", fn))
''')
    assert path_urls(tmp_path, code) == []