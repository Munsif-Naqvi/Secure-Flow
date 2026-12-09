"""The command_injection rule (docs/03-detection-rules.md, unsafe input).

Command injection means a value the visitor typed is passed to a system shell
command (such as `os.system(...)` or `subprocess.run(..., shell=True)`). The
visitor can then add shell operators like `; rm -rf /` or `&& whoami`.

The rule uses the shared taint tracker (`secureflow.taint`) inside one route
function:
1. SOURCE: request.args, request.form, request.values, request.get_json() /
   request.json, request.files, request.headers, request.cookies, or a URL
   variable such as <tool_name> in /tools/<tool_name>.
2. SPREAD: moves into variables and through string building (+, %, f-strings,
   .format(), lists).
3. SINK:
   - `os.system(...)` or `os.popen(...)` (always invokes a shell)
   - `subprocess.run(...)`, `subprocess.Popen(...)`, `subprocess.call(...)`,
     `subprocess.check_call(...)`, or `subprocess.check_output(...)` when
     `shell=True` is passed.
4. SANITIZER: `shlex.quote(...)`, `int(...)`, and `float(...)` make the value
   safe for a shell command.

Passing a list of arguments to `subprocess.run(["ping", "-c", "1", host])`
without `shell=True` is safe because Python runs the program directly without
a shell.

Like the other rules, this only reads the code. Every finding is "unconfirmed".
"""

import ast

from secureflow.rules import match_key
from secureflow.taint import _call_name, describe_source, find_tainted_sink

# Functions that make a visitor value safe inside a shell command.
SANITIZERS = {"shlex.quote", "quote", "int", "float"}

# Functions that always run their command through a system shell.
ALWAYS_SHELL_SINKS = {"os.system", "os.popen"}

# subprocess functions that invoke a shell only when `shell=True` is passed.
SUBPROCESS_SINKS = {
    "subprocess.run",
    "subprocess.Popen",
    "subprocess.call",
    "subprocess.check_call",
    "subprocess.check_output",
}


def command_injection_findings(routes):
    """Return the command_injection findings: one per route, at the first unsafe command."""
    findings = []
    for route in routes:
        hit = unsafe_command(route)
        if hit is not None:
            findings.append(make_finding(route, hit))
    return findings


def _has_shell_true(call_node):
    """Return True if the call has keyword argument `shell=True`."""
    for kw in call_node.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


def _command_sink(call_node, check_taint):
    """Return the taint source if `call_node` runs a tainted command in a shell, else None."""
    if not call_node.args:
        return None
    name = _call_name(call_node.func)
    if name in ALWAYS_SHELL_SINKS:
        return check_taint(call_node.args[0])
    if name in SUBPROCESS_SINKS and _has_shell_true(call_node):
        return check_taint(call_node.args[0])
    return None


def unsafe_command(route):
    """(line number, visitor value as (key, place)) of the first unsafe command in the handler, or None."""
    return find_tainted_sink(route, _command_sink, sanitizers=SANITIZERS)


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(route, hit):
    line, source = hit
    methods = ", ".join(route.http_methods)
    return (
        "This route (" + methods + " " + route.url_path + ") passes a value the visitor chooses ("
        + describe_source(source) + ") into a system shell command on line " + str(line) + ". "
        "A visitor can add shell operators (such as `;` or `&&`) and run commands of their own on the server. "
        "Pass an argument list to `subprocess.run([...])` without `shell=True`, "
        "or clean the value with `shlex.quote()`. "
        "This was found by reading the code and has not been tested live."
    )


def make_finding(route, hit):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        "finding_match_key": match_key(route.url_path, "command_injection", route.file_path),
        "problem_class": "unsafe_input",
        "problem_type": "command_injection",
        "severity": "High",
        "finding_status": "unconfirmed",
        "url_path": route.url_path,
        "file_path": route.file_path,
        "line_number": hit[0],
        "explanation": explanation(route, hit),
    }