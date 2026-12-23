"""The template_injection rule (docs/03-detection-rules.md, unsafe input).

Server-Side Template Injection (SSTI) happens when a value the visitor typed
is built directly into the template source string (for example
`render_template_string("<h1>Hello " + name + "</h1>")` or `Template(name)`).
The visitor can type template expressions such as `{{ 7 * 7 }}` or
`{{ config }}` and execute Python code on the server.

The rule uses the shared taint tracker (`secureflow.taint`) inside one route
function:
1. SOURCE: request.args, request.form, request.values, request.get_json() /
   request.json, request.files, request.headers, request.cookies, or a URL
   variable such as <text> in /banner/<text>.
2. SPREAD: moves into variables and through string building (+, %, f-strings,
   .format()).
3. SINK: the first argument (the template source) of
   - `render_template_string(...)` / `flask.render_template_string(...)`
   - `Template(...)` / `jinja2.Template(...)`
   - `env.from_string(...)`
4. SANITIZER: `int(...)` and `float(...)` (a plain number cannot contain
   Jinja2 template tags `{{ ... }}` or `{% ... %}`).

Passing a visitor value as a template context variable
(`render_template("page.html", name=name)` or
`render_template_string("<h1>Hello {{ name }}</h1>", name=name)`) is safe
because Jinja2 treats context variables as data, not template syntax.

Like the other rules, this only reads the code. Every finding is "unconfirmed".
"""

import ast

from secureflow.rules import match_key
from secureflow.taint import _call_name, describe_source, find_tainted_sink

# Numbers cannot contain Jinja2 template syntax (`{{ ... }}` or `{% ... %}`).
SANITIZERS = {"int", "float"}

# Functions where the first argument is raw template source code.
TEMPLATE_SOURCE_SINKS = {
    "render_template_string",
    "flask.render_template_string",
    "Template",
    "jinja2.Template",
}


def template_injection_findings(routes):
    """Return the template_injection findings: one per route, at the first unsafe template."""
    findings = []
    for route in routes:
        hit = unsafe_template(route)
        if hit is not None:
            findings.append(make_finding(route, hit))
    return findings


def _template_sink(call_node, check_taint):
    """Return the taint source if `call_node` compiles a tainted template string, else None."""
    if not call_node.args:
        return None
    name = _call_name(call_node.func)
    if name in TEMPLATE_SOURCE_SINKS:
        # Only the first argument (the template source) is compiled as Jinja2 syntax;
        # keyword arguments (`name=value`) are safe context variables.
        return check_taint(call_node.args[0])
    if isinstance(call_node.func, ast.Attribute) and call_node.func.attr == "from_string":
        return check_taint(call_node.args[0])
    return None


def unsafe_template(route):
    """(line number, visitor value as (key, place)) of the first unsafe template, or None."""
    return find_tainted_sink(route, _template_sink, sanitizers=SANITIZERS)


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(route, hit):
    line, source = hit
    methods = ", ".join(route.http_methods)
    return (
        "This route (" + methods + " " + route.url_path + ") builds a template from a value the visitor chooses ("
        + describe_source(source) + ") on line " + str(line) + ". "
        "A visitor can type template expressions such as `{{ 7*7 }}` and run code on the server. "
        "Render a template file with `render_template(\"page.html\", name=value)` or pass the visitor "
        "value as a keyword variable instead of joining it into the template string. "
        "This was found by reading the code and has not been tested live."
    )


def make_finding(route, hit):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        "finding_match_key": match_key(route.url_path, "template_injection", route.file_path),
        "problem_class": "unsafe_input",
        "problem_type": "template_injection",
        "severity": "High",
        "finding_status": "unconfirmed",
        "url_path": route.url_path,
        "file_path": route.file_path,
        "line_number": hit[0],
        "explanation": explanation(route, hit),
    }