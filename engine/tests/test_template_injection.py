"""The template_injection rule (unsafe input).

fixtures/ssti_app has one route per case; the comment above each route says
whether it should be flagged and why. A few more cases are written to a
temporary folder below.
"""

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

RESULT = run_engine(FIXTURES / "ssti_app")
SSTI = {f["url_path"]: f for f in RESULT["findings"] if f["problem_type"] == "template_injection"}


def ssti_findings(tmp_path, code):
    """Write `code` as app.py in a temporary folder, scan it, return the template_injection findings."""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    result = run_engine(tmp_path)
    return [f for f in result["findings"] if f["problem_type"] == "template_injection"]


def ssti_paths(tmp_path, code):
    return sorted(f["url_path"] for f in ssti_findings(tmp_path, code))


HEADER = '''
import jinja2
from flask import Flask, render_template, render_template_string, request
app = Flask(__name__)
'''


def route(body, path="/x"):
    lines = "\n".join("    " + line for line in body.strip("\n").split("\n"))
    return HEADER + '\n@app.route("' + path + '")\ndef view():\n' + lines + "\n"


# --- the sample app -------------------------------------------------------

def test_exactly_the_unsafe_routes_are_flagged():
    assert sorted(SSTI) == [
        "/banner/<text>",
        "/greet/concat",
        "/greet/fstring",
        "/preview/jinja_template",
    ]


def test_safe_templates_are_not_flagged():
    for path in [
        "/safe/render_template",
        "/safe/context_var",
        "/safe/jinja_context",
        "/safe/fixed",
    ]:
        assert path not in SSTI, path


def test_finding_fields_and_explanation():
    finding = SSTI["/greet/concat"]
    assert finding["problem_class"] == "unsafe_input"
    assert finding["severity"] == "High"
    assert finding["finding_status"] == "unconfirmed"
    assert finding["file_path"] == "app.py"
    assert finding["line_number"] == 16
    assert "(name from the query string)" in finding["explanation"]
    assert "has not been tested live" in finding["explanation"]


def test_output_follows_the_schema():
    assert schema_errors(RESULT, load_schema()) == []


# --- more cases, written to a temporary folder ----------------------------

def test_qualified_jinja2_template_is_flagged(tmp_path):
    code = route('''
tpl = jinja2.Template(request.args.get("tpl"))
return tpl.render()
''')
    assert ssti_paths(tmp_path, code) == ["/x"]


def test_int_sanitizes_template_value(tmp_path):
    code = route('''
num = int(request.args.get("num"))
return render_template_string(f"<p>Item #{num}</p>")
''')
    assert ssti_paths(tmp_path, code) == []


def test_strip_does_not_clean_template_string(tmp_path):
    code = route('''
name = request.args.get("name").strip()
return render_template_string("Hello " + name)
''')
    assert ssti_paths(tmp_path, code) == ["/x"]