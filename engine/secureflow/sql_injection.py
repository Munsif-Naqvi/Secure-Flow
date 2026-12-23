"""The sql_injection rule (docs/03-detection-rules.md, unsafe input).

SQL injection means a value the visitor typed becomes part of the SQL text.
The visitor can then add SQL of their own, for example  ' OR '1'='1.

The rule uses the shared taint tracker (`secureflow.taint`) inside one route
function:
1. SOURCE: request.args, request.form, request.values, request.get_json() /
   request.json, request.files, request.headers, request.cookies, or a URL
   variable such as <name> in /store/<name>.
2. SPREAD: moves into variables (`name = request.args.get("n")`, `sql = "..." + name`)
   and through string building (+, %, f-strings, .format()).
3. SINK: the first argument of `.execute(...)` or `.executemany(...)`, which is
   the SQL text.
4. SANITIZER: `int(...)` and `float(...)` turn the value into a number, so a
   value that went through them is no longer a suspect. `.strip()`, `.lower()`
   and similar do NOT clean a value.

Values passed separately, as in `execute("... WHERE name = ?", (name,))`, are
never part of the SQL text, so they are not flagged: only the first argument
is looked at.

Like the other rules, this only reads the code. Every finding is "unconfirmed".
"""

import ast

from secureflow.rules import match_key
from secureflow.taint import describe_source, find_tainted_sink

# The only things that make a value safe inside SQL text: they turn it into a number.
SANITIZERS = {"int", "float"}

# A call such as `cursor.execute(...)`: the SQL text is its first argument.
SINK_METHODS = {"execute", "executemany"}


def sql_injection_findings(routes):
    """Return the sql_injection findings: one per route, at the first unsafe query."""
    findings = []
    for route in routes:
        hit = unsafe_query(route)
        if hit is not None:
            findings.append(make_finding(route, hit))
    return findings


def _sql_sink(call_node, check_taint):
    """Return the taint source if `call_node` is `.execute(tainted_sql, ...)`, else None."""
    if (isinstance(call_node.func, ast.Attribute)
            and call_node.func.attr in SINK_METHODS
            and call_node.args):
        # Only the SQL text (first argument) matters. Parameters passed after
        # it are sent to the database separately and cannot change the SQL.
        return check_taint(call_node.args[0])
    return None


def unsafe_query(route):
    """(line number, visitor value as (key, place)) of the first unsafe query in the handler, or None."""
    return find_tainted_sink(route, _sql_sink, sanitizers=SANITIZERS)


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(route, hit):
    line, source = hit
    methods = ", ".join(route.http_methods)
    return (
        "This route (" + methods + " " + route.url_path + ") puts a value the visitor chooses ("
        + describe_source(source) + ") into the text of an SQL query on line " + str(line) + ". "
        "A visitor can type SQL of their own and read or change data they should not reach. "
        "Pass the value separately (for example `execute(\"... WHERE name = ?\", (name,))`) "
        "or convert it with int() when it must be a number. "
        "This was found by reading the code and has not been tested live."
    )


def make_finding(route, hit):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        "finding_match_key": match_key(route.url_path, "sql_injection", route.file_path),
        "problem_class": "unsafe_input",
        "problem_type": "sql_injection",
        "severity": "High",  # the visitor controls the query text
        "finding_status": "unconfirmed",
        "url_path": route.url_path,
        "file_path": route.file_path,
        "line_number": hit[0],  # the line of the .execute(...) call, the sink
        "explanation": explanation(route, hit),
    }