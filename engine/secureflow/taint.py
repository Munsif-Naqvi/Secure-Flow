"""Shared taint tracking inside one route handler (docs/12-handover-fyp1-final.md, section 5).

Follows a visitor-controlled value inside a single Flask route function:
1. SOURCE: request.args, request.form, request.values, request.get_json() /
   request.json, request.files, request.headers, request.cookies, or a URL
   variable such as <name> in /store/<name>.
2. SPREAD: moves into variables (`x = request.args.get("n")`, `y = "..." + x`)
   and through expressions (+, %, f-strings, .format(), etc.).
3. SANITIZER: rule-specific functions (for example `int(...)` for SQL, or
   `secure_filename(...)` for file paths) that make the value safe. Methods
   like `.strip()` or `.lower()` do NOT clean a value.
4. SINK: checked by each rule using `find_tainted_sink(...)` or `taint_of(...)`.
"""

import ast
import re

from secureflow.constants import VISITOR_SOURCES
from secureflow.routes import last_name, static_text

# Where a visitor value can come from: `request.<name>`.
SOURCES = dict(VISITOR_SOURCES)
SOURCES.update({
    "files": "from the uploaded files",
    "headers": "from the request headers",
    "cookies": "from the cookies",
})

# Flask only lets digits (int, float) or a UUID through these URL converters.
SAFE_CONVERTERS = {"int", "float", "uuid"}


def url_variables_of(route, function):
    """Return URL variable names in <...> that the handler takes as arguments.

    Variables with safe converters like `<int:id>` are excluded.
    """
    arguments = {argument.arg for argument in function.args.args}
    names = set()
    for converter, name in re.findall(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>", route.url_path):
        if converter not in SAFE_CONVERTERS:
            names.add(name)
    return arguments & names


def direct_source(node, url_variables, tainted):
    """Return (key or None, place) if `node` itself is a visitor value, else None."""
    if isinstance(node, ast.Name):
        if node.id in url_variables:
            return node.id, "in the URL path"
        return tainted.get(node.id)
    if isinstance(node, ast.Attribute) and node.attr in SOURCES and last_name(node.value) == "request":
        return None, SOURCES[node.attr]
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get_json"
            and last_name(node.func.value) == "request"):
        return None, SOURCES["json"]
    return None


def keyed_read(node):
    """Return (container, key text) for x.get("key") or x["key"], else (None, None)."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get" and node.args:
        return node.func.value, static_text(node.args[0], {})
    if isinstance(node, ast.Subscript):
        return node.value, static_text(node.slice, {})
    return None, None


def _call_name(func_node):
    """Return the dotted or simple name of a called function (e.g. 'int' or 'shlex.quote')."""
    if isinstance(func_node, ast.Name):
        return func_node.id
    if isinstance(func_node, ast.Attribute):
        prefix = _call_name(func_node.value)
        return f"{prefix}.{func_node.attr}" if prefix else func_node.attr
    return None


def taint_of(node, url_variables, tainted, sanitizers=frozenset()):
    """Return (key, place) if `node` holds a visitor-controlled value, else None.

    `sanitizers` is a set of function names (e.g. {"int", "float"} or
    {"secure_filename", "os.path.basename"}) that clean their arguments.
    """
    if isinstance(node, ast.Call):
        name = _call_name(node.func)
        if name in sanitizers:
            return None

    # data.get("title") or data["title"]: the key names the value.
    container, key = keyed_read(node)
    if container is not None:
        source = taint_of(container, url_variables, tainted, sanitizers)
        if source is not None:
            return (key or source[0]), source[1]

    # request.args, request.get_json(), a URL variable, or an already-tainted variable.
    source = direct_source(node, url_variables, tainted)
    if source is not None:
        return source

    # Anything built from tainted parts (a + b, f"{a}", a % b, a.strip(), a.format(b) ...)
    # stays tainted.
    for child in ast.iter_child_nodes(node):
        source = taint_of(child, url_variables, tainted, sanitizers)
        if source is not None:
            return source
    return None


def spread(node, url_variables, tainted, directly_in_body, sanitizers=frozenset()):
    """Update `tainted` in place for one assignment statement."""
    if isinstance(node, ast.Assign):
        names = [target.id for target in node.targets if isinstance(target, ast.Name)]
    else:
        names = [node.target.id] if isinstance(node.target, ast.Name) else []

    source = taint_of(node.value, url_variables, tainted, sanitizers)
    for name in names:
        if source is not None:
            tainted.setdefault(name, source)
        elif directly_in_body and not isinstance(node, ast.AugAssign) and name in tainted:
            # Re-assigned to a clean value directly in the function body: clean from here on.
            # Inside an if / for / try we cannot be sure it runs, so it stays tainted.
            del tainted[name]


def describe_source(source):
    """Format ("id", "from the query string") as "id from the query string"."""
    key, place = source
    return (key + " " if key else "a value ") + place


def find_tainted_sink(route, sink_checker, sanitizers=frozenset()):
    """Walk a route handler in code order and return the first sink hit, or None.

    `sink_checker(node, check_taint)` is called for every `ast.Call` in the handler,
    where `check_taint(expr)` returns (key, place) if `expr` is tainted else None.
    If `sink_checker` returns a source tuple, `find_tainted_sink` returns
    `(node.lineno, source)`.
    """
    function = route.handler
    if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None

    url_variables = url_variables_of(route, function)
    top_level = set(map(id, function.body))

    events = []
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value is not None:
            events.append(((node.end_lineno, node.end_col_offset), "assign", node))
        elif isinstance(node, ast.Call):
            events.append(((node.lineno, node.col_offset), "call", node))
    events.sort(key=lambda event: event[0])

    tainted = {}
    check_taint = lambda expr: taint_of(expr, url_variables, tainted, sanitizers)

    for _, kind, node in events:
        if kind == "assign":
            spread(node, url_variables, tainted, directly_in_body=id(node) in top_level, sanitizers=sanitizers)
        else:
            source = sink_checker(node, check_taint)
            if source is not None:
                return node.lineno, source
    return None