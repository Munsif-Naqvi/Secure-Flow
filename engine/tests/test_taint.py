"""Unit tests for the shared taint tracker (secureflow.taint)."""

import ast
from types import SimpleNamespace

from secureflow.taint import describe_source, find_tainted_sink


def _make_route(code, url_path="/test"):
    """Parse a single Flask route function into a lightweight route object."""
    tree = ast.parse(code)
    func = next(n for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
    return SimpleNamespace(url_path=url_path, handler=func)


def _dangerous_sink(call_node, check_taint):
    """Dummy sink: flags `danger(x)` if `x` is tainted."""
    if isinstance(call_node.func, ast.Name) and call_node.func.id == "danger" and call_node.args:
        return check_taint(call_node.args[0])
    return None


def _run_taint(code, url_path="/test", sanitizers=frozenset()):
    route = _make_route(code, url_path=url_path)
    return find_tainted_sink(route, _dangerous_sink, sanitizers=sanitizers)


# --- Sources --------------------------------------------------------------

def test_sources_from_request_attributes_and_methods():
    cases = [
        ('x = request.args.get("q")\ndanger(x)', ("q", "from the query string")),
        ('x = request.form["user"]\ndanger(x)', ("user", "from the form")),
        ('x = request.values.get("v")\ndanger(x)', ("v", "from the request")),
        ('x = request.get_json()["item"]\ndanger(x)', ("item", "from the JSON body")),
        ('x = request.json.get("id")\ndanger(x)', ("id", "from the JSON body")),
        ('x = request.files["doc"].filename\ndanger(x)', ("doc", "from the uploaded files")),
        ('x = request.headers.get("X-Token")\ndanger(x)', ("X-Token", "from the request headers")),
        ('x = request.cookies["sid"]\ndanger(x)', ("sid", "from the cookies")),
    ]
    for body, expected in cases:
        code = "def view():\n" + "\n".join("    " + line for line in body.splitlines())
        hit = _run_taint(code)
        assert hit is not None, body
        assert hit[1] == expected


def test_url_variable_source_and_safe_converters():
    unsafe = _run_taint("def view(slug):\n    danger(slug)", url_path="/post/<slug>")
    assert unsafe == (2, ("slug", "in the URL path"))

    safe_int = _run_taint("def view(uid):\n    danger(uid)", url_path="/user/<int:uid>")
    assert safe_int is None

    safe_uuid = _run_taint("def view(uid):\n    danger(uid)", url_path="/item/<uuid:uid>")
    assert safe_uuid is None


# --- Spreading ------------------------------------------------------------

def test_taint_spreads_through_variables_and_string_operations():
    code = """
def view():
    raw = request.args.get("name")
    step1 = raw
    step2 = "prefix_" + step1
    step3 = f"{step2}_suffix"
    step4 = "%s" % step3
    step5 = "{}".format(step4)
    danger(step5)
"""
    hit = _run_taint(code)
    assert hit == (9, ("name", "from the query string"))


def test_augassign_spreads_taint():
    code = """
def view():
    cmd = "echo "
    cmd += request.args.get("msg")
    danger(cmd)
"""
    hit = _run_taint(code)
    assert hit == (5, ("msg", "from the query string"))


# --- Sanitizers vs Non-Sanitizers -----------------------------------------

def test_strip_and_lower_do_not_clean_taint():
    code = """
def view():
    val = request.args.get("name").strip().lower()
    danger(val)
"""
    hit = _run_taint(code, sanitizers={"int", "secure_filename"})
    assert hit == (4, ("name", "from the query string"))


def test_configured_sanitizers_clean_taint():
    code_int = """
def view():
    val = int(request.args.get("num"))
    danger(val)
"""
    assert _run_taint(code_int, sanitizers={"int"}) is None

    code_dotted = """
def view():
    val = shlex.quote(request.args.get("arg"))
    danger(val)
"""
    assert _run_taint(code_dotted, sanitizers={"shlex.quote"}) is None


def test_reassignment_to_clean_value_in_main_body_clears_taint():
    code = """
def view():
    val = request.args.get("name")
    val = secure_filename(val)
    danger(val)
"""
    assert _run_taint(code, sanitizers={"secure_filename"}) is None


def test_reassignment_inside_if_does_not_clear_taint():
    code = """
def view():
    val = request.args.get("name")
    if True:
        val = secure_filename(val)
    danger(val)
"""
    hit = _run_taint(code, sanitizers={"secure_filename"})
    assert hit == (6, ("name", "from the query string"))


def test_describe_source_formatting():
    assert describe_source(("id", "from the query string")) == "id from the query string"
    assert describe_source((None, "from the JSON body")) == "a value from the JSON body"