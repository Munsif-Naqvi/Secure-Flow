"""The path_traversal rule (docs/03-detection-rules.md, unsafe input).

Path traversal means a value the visitor typed is used to build a file path
(for example in `open(...)`, `send_file(...)`, or `os.remove(...)`). A visitor
can pass `../../etc/passwd` or `..\\..\\secret.txt` to escape the intended
folder and read or delete files they should not reach.

The rule uses the shared taint tracker (`secureflow.taint`) inside one route
function:
1. SOURCE: request.args, request.form, request.values, request.get_json() /
   request.json, request.files, request.headers, request.cookies, or a URL
   variable such as <subpath> in /files/<path:subpath>.
2. SPREAD: moves into variables and through string building (+, %, f-strings,
   .format(), `os.path.join(...)`).
3. SINK: the first path argument of `open(...)`, `send_file(...)`,
   `send_from_directory(...)` (second argument: filename), `os.remove(...)`,
   `os.unlink(...)`, `os.rmdir(...)`, or `shutil.rmtree(...)`.
4. SANITIZER: `secure_filename(...)`, `os.path.basename(...)`, `basename(...)`,
   `safe_join(...)`, `werkzeug.utils.safe_join(...)`, `int(...)`, and `float(...)`.

Like the other rules, this only reads the code. Every finding is "unconfirmed".
"""

from secureflow.rules import match_key
from secureflow.taint import _call_name, describe_source, find_tainted_sink

# Functions that strip directory components or enforce safe base-dir joining.
SANITIZERS = {
    "secure_filename",
    "werkzeug.utils.secure_filename",
    "os.path.basename",
    "basename",
    "safe_join",
    "werkzeug.utils.safe_join",
    "int",
    "float",
}

# File operations where the first argument is a file path.
FIRST_ARG_SINKS = {
    "open",
    "io.open",
    "send_file",
    "flask.send_file",
    "os.remove",
    "os.unlink",
    "os.rmdir",
    "shutil.rmtree",
}

# File operations where the second argument is the visitor-controlled filename
# (e.g. `send_from_directory(directory, filename)`).
SECOND_ARG_SINKS = {
    "send_from_directory",
    "flask.send_from_directory",
}


def path_traversal_findings(routes):
    """Return the path_traversal findings: one per route, at the first unsafe file operation."""
    findings = []
    for route in routes:
        hit = unsafe_file_access(route)
        if hit is not None:
            findings.append(make_finding(route, hit))
    return findings


def _path_sink(call_node, check_taint):
    """Return the taint source if `call_node` accesses a tainted file path, else None."""
    name = _call_name(call_node.func)
    if name in FIRST_ARG_SINKS and call_node.args:
        return check_taint(call_node.args[0])
    if name in SECOND_ARG_SINKS and len(call_node.args) >= 2:
        return check_taint(call_node.args[1])
    return None


def unsafe_file_access(route):
    """(line number, visitor value as (key, place)) of the first unsafe file access, or None."""
    return find_tainted_sink(route, _path_sink, sanitizers=SANITIZERS)


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(route, hit):
    line, source = hit
    methods = ", ".join(route.http_methods)
    return (
        "This route (" + methods + " " + route.url_path + ") uses a value the visitor chooses ("
        + describe_source(source) + ") in a file path on line " + str(line) + ". "
        "A visitor can include `../` to escape the intended folder and read or remove other files. "
        "Clean the filename with `secure_filename()` or `os.path.basename()`, "
        "or join paths with `werkzeug.utils.safe_join()`. "
        "This was found by reading the code and has not been tested live."
    )


def make_finding(route, hit):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        "finding_match_key": match_key(route.url_path, "path_traversal", route.file_path),
        "problem_class": "unsafe_input",
        "problem_type": "path_traversal",
        "severity": "High",
        "finding_status": "unconfirmed",
        "url_path": route.url_path,
        "file_path": route.file_path,
        "line_number": hit[0],
        "explanation": explanation(route, hit),
    }