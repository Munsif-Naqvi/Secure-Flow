"""The command_injection rule (unsafe input).

fixtures/cmdi_app has one route per case; the comment above each route says
whether it should be flagged and why. A few more cases are written to a
temporary folder below.
"""

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

RESULT = run_engine(FIXTURES / "cmdi_app")
CMDI = {f["url_path"]: f for f in RESULT["findings"] if f["problem_type"] == "command_injection"}


def cmdi_findings(tmp_path, code):
    """Write `code` as app.py in a temporary folder, scan it, return the command_injection findings."""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    result = run_engine(tmp_path)
    return [f for f in result["findings"] if f["problem_type"] == "command_injection"]


def cmdi_paths(tmp_path, code):
    return sorted(f["url_path"] for f in cmdi_findings(tmp_path, code))


HEADER = '''
import os
import shlex
import subprocess
from flask import Flask, request
app = Flask(__name__)
'''


def route(body, path="/x"):
    lines = "\n".join("    " + line for line in body.strip("\n").split("\n"))
    return HEADER + '\n@app.route("' + path + '")\ndef view():\n' + lines + "\n"


# --- the sample app -------------------------------------------------------

def test_exactly_the_unsafe_routes_are_flagged():
    assert sorted(CMDI) == [
        "/check/shell_output",
        "/check/shell_popen",
        "/check/shell_run",
        "/lookup/popen",
        "/ping/system",
        "/tools/<tool_name>",
    ]


def test_safe_commands_are_not_flagged():
    for path in [
        "/safe/list_run",
        "/safe/shell_false",
        "/safe/shlex_quote",
        "/safe/int_arg",
        "/safe/fixed",
    ]:
        assert path not in CMDI, path


def test_finding_fields_and_explanation():
    finding = CMDI["/ping/system"]
    assert finding["problem_class"] == "unsafe_input"
    assert finding["severity"] == "High"
    assert finding["finding_status"] == "unconfirmed"
    assert finding["file_path"] == "app.py"
    assert finding["line_number"] == 18
    assert "(host from the query string)" in finding["explanation"]
    assert "has not been tested live" in finding["explanation"]


def test_output_follows_the_schema():
    assert schema_errors(RESULT, load_schema()) == []


# --- more cases, written to a temporary folder ----------------------------

def test_subprocess_call_and_check_call_with_shell_true(tmp_path):
    code = HEADER + '''
@app.route("/a")
def a():
    subprocess.call("echo " + request.args.get("x"), shell=True)
    return "ok"

@app.route("/b")
def b():
    subprocess.check_call("echo " + request.args.get("x"), shell=True)
    return "ok"
'''
    assert cmdi_paths(tmp_path, code) == ["/a", "/b"]


def test_subprocess_with_shell_truthy_non_true_is_not_flagged(tmp_path):
    code = route('''
host = request.args.get("host")
subprocess.run(["ping", host], shell=False)
''')
    assert cmdi_paths(tmp_path, code) == []


def test_strip_does_not_clean_command_argument(tmp_path):
    code = route('''
host = request.args.get("host").strip()
os.system("ping -c 1 " + host)
''')
    assert cmdi_paths(tmp_path, code) == ["/x"]


def test_reassignment_with_shlex_quote_clears_taint(tmp_path):
    code = route('''
host = request.args.get("host")
host = shlex.quote(host)
os.system("ping -c 1 " + host)
''')
    assert cmdi_paths(tmp_path, code) == []