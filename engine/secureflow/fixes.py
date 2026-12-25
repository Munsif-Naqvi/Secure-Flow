"""Fix suggestions (SRS 4.9, FYP-1 part: suggestion, preview and apply).

A fix is built from a fixed rule for each problem type, never guessed. The
main idea is "copy what the project already does": for example, the fix for a
route with no login check adds the login decorator that the project already
uses on its other routes. When there is nothing safe to copy, the answer is
"No automatic fix for this one" with plain advice (FIX-8).

This file only *describes* the change. The extension shows it as a preview
and writes the file only when the developer clicks Apply (FIX-2, FIX-3).

An edit says: at line `line` of `file_path`, remove `remove` lines, then put
`insert` (a list of lines, without line endings) in their place. All line
numbers refer to the file as it is now, before any edit is made, and the
edits of one fix never overlap. Whole lines are replaced, so the lines around
the change keep their comments and formatting exactly (FIX-4).

Rules: docs/20-fix-suggestions.md.
"""

import ast
import os
from collections import Counter

from secureflow import command_injection, env_file, path_traversal, secrets, sql_injection, template_injection
from secureflow.protections import protection_label
from secureflow.taint import _call_name, find_tainted_sink

FIX_FORMAT_VERSION = "1.0"

# Plain advice for every problem type. It is shown with every suggestion,
# and on its own when no automatic fix fits.
ADVICE = {
    "missing_login": (
        "Add a login check to this route, for example the login decorator your other routes use, "
        "placed below the route decorator. If the route is meant to be public, mark it as public instead."
    ),
    "missing_role_check": (
        "Check the visitor's role before doing anything, for example with a role decorator or "
        "`if <user is not an admin>: abort(403)` at the start of the handler."
    ),
    "missing_ownership_check": (
        "Make sure the record belongs to the logged-in user: add the user's id to the query "
        "(for example `AND user_id = ?` with the id from the session), or compare the owner "
        "with the logged-in user and return 403 when they differ."
    ),
    "sql_injection": (
        "Never build SQL text from visitor values. Write `?` (or `%s` for some drivers) where the value "
        "goes and pass the values separately: `db.execute(\"... WHERE title = ?\", (q,))`."
    ),
    "command_injection": (
        "Do not run a shell command built from visitor values. Pass the command as a list, without "
        "shell=True: `subprocess.run([\"ping\", \"-c\", \"1\", host])`. Better still, check the value against "
        "the values you expect."
    ),
    "path_traversal": (
        "Do not join a visitor value onto a folder path yourself. Use "
        "`send_from_directory(folder, name)`, or clean the name with `werkzeug.utils.secure_filename` first."
    ),
    "template_injection": (
        "Do not build template text from visitor values. Keep the template fixed and pass the value in: "
        "`render_template_string(\"Hello {{ name }}\", name=name)`."
    ),
    "hardcoded_secret": (
        "Read the secret from the environment instead, for example `os.environ[\"SECRET_KEY\"]`, and put "
        "the real value in a .env file that git ignores. The old value is still in your git history, "
        "so replace it with a new one."
    ),
    "env_file_not_ignored": (
        "Add the .env file to .gitignore. If it was already committed, run `git rm --cached .env`, "
        "commit, and change every secret it holds, because they are still in the git history."
    ),
}


def suggest_fix(project_path, analysis, file_path, line_number, problem_type):
    """Return the fix suggestion (a dict, printed as JSON) for one finding.

    `analysis` is main.analyse(project_path). The finding is found again by
    file, line and problem type; if the scan no longer reports it (the code
    changed), the answer says so.
    """
    finding = None
    for candidate in analysis.findings:
        if (candidate["file_path"] == file_path and candidate["line_number"] == line_number
                and candidate["problem_type"] == problem_type):
            finding = candidate
            break

    result = {
        "fix_format_version": FIX_FORMAT_VERSION,
        "file_path": file_path,
        "line_number": line_number,
        "problem_type": problem_type,
        "advice": ADVICE.get(problem_type, ""),
    }
    if finding is None:
        result.update(status="finding_not_found", title="",
                      reason="The scan no longer reports this problem here. Scan again.", edits=[])
        return result

    builder = FIX_BUILDERS.get(problem_type)
    fix = builder(project_path, analysis, finding) if builder else None
    if isinstance(fix, Fix):
        result.update(status="fix_available", title=fix.title, reason="", edits=fix.edits)
    else:
        # `fix` is then the reason no rule fits, or None for "no rule yet".
        result.update(status="no_automatic_fix", title="",
                      reason=fix or "SecureFlow has no automatic fix for this problem type.", edits=[])
    return result


class Fix:
    """A fix: a short title for the preview and its list of edits."""

    def __init__(self, title, edits):
        self.title = title
        self.edits = edits


def edit(file_path, line, remove, insert):
    return {"file_path": file_path, "line": line, "remove": remove, "insert": insert}


def apply_edits(text, edits):
    """Apply one file's edits to its text and return the new text.

    The extension does the same in TypeScript. This copy is for the tests,
    which apply a fix and scan again to check the problem is gone.
    """
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.split(newline)
    # From the bottom up, so the line numbers of the edits not yet made stay right.
    for change in sorted(edits, key=lambda change: change["line"], reverse=True):
        start = change["line"] - 1
        lines[start:start + change["remove"]] = change["insert"]
    return newline.join(lines)


def read_lines(project_path, file_path):
    """The file's lines without line endings."""
    with open(os.path.join(project_path, file_path), encoding="utf-8") as handle:
        return handle.read().splitlines()


def indent_of(line):
    return line[:len(line) - len(line.lstrip())]


# ---------------------------------------------------------------------------
# missing_login: add the login decorator the project already uses
# ---------------------------------------------------------------------------

# Decorator names with one of these words check a role, not only the login,
# so they are not copied onto an ordinary route.
ROLE_WORDS = ("admin", "role", "permission", "superuser", "moderator")


def fix_missing_login(project_path, analysis, finding):
    route = route_of(analysis, finding)
    if route is None:
        return "SecureFlow could not find the route of this finding."
    handler = route.handler
    if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)) or not written_with_decorator(route):
        return ("This route is registered with add_url_rule, so there is no decorator line "
                "to add the login check to.")
    lines = read_lines(project_path, route.file_path)
    def_line = handler.lineno  # the "def" line, below all decorators
    indent = indent_of(lines[def_line - 1])

    # A login decorator above the route decorator is ignored by Flask: move it below.
    if route.misplaced_protections:
        edits = []
        moved = []
        for decorator in route.decorators_above:
            if not protection_label(decorator):
                continue
            # The decorator's text runs from lineno to end_lineno; its "@" is on the first line.
            first, last = decorator.lineno - 1, decorator.end_lineno
            if not lines[first].lstrip().startswith("@"):
                return "The misplaced login decorator is not on a line of its own, so SecureFlow cannot move it."
            edits.append(edit(route.file_path, decorator.lineno, last - first, []))
            moved += [indent + line.strip() for line in lines[first:last]]
        edits.append(edit(route.file_path, def_line, 0, moved))
        return Fix("Move " + ", ".join("@" + name for name in route.misplaced_protections)
                   + " below the route decorator", edits)

    choice = login_decorator_to_copy(analysis, route)
    if choice is None:
        return ("SecureFlow did not find a login decorator on your other routes to copy, "
                "so it does not guess which one your app uses.")
    text, import_line = choice
    edits = []
    if import_line:
        edits.append(edit(route.file_path, import_insert_line(analysis.files[route.file_path].tree), 0, [import_line]))
    edits.append(edit(route.file_path, def_line, 0, [indent + "@" + text]))
    return Fix("Add @" + text + " to this route", edits)


def route_of(analysis, finding):
    for route in analysis.routes:
        if route.file_path == finding["file_path"] and route.line_number == finding["line_number"] \
                and route.url_path == finding["url_path"]:
            return route
    return None


def written_with_decorator(route):
    """True for `@x.route` routes (on a function, or on a MethodView class).
    False for add_url_rule, whose handler may be shared or defined elsewhere."""
    if route.view_class is not None:
        return True
    return any(getattr(decorator, "lineno", None) == route.line_number
               for decorator in route.handler.decorator_list)


def login_decorator_to_copy(analysis, route, want_role=False):
    """Pick the login decorator the project already uses on other routes
    (with want_role, a role decorator such as @admin_required instead).

    Returns (decorator text, import line or None), or None if there is no
    safe choice. Decorators in the same file come first, then the most used.
    """
    target = analysis.files[route.file_path]
    counts = Counter()
    sources = {}  # decorator text -> file it was seen in
    for other in analysis.routes:
        for decorator in other.decorators:
            label = protection_label(decorator)
            if not label:
                continue
            text = ast.unparse(decorator)
            if any(word in text.lower() for word in ROLE_WORDS) != want_role:
                continue
            same_file = other.file_path == route.file_path
            counts[(same_file, text)] += 1
            sources.setdefault(text, other.file_path)
    # Same file first, then the most used, then by name so the choice never changes.
    for (_same_file, text), _count in sorted(counts.items(), key=lambda item: (not item[0][0], -item[1], item[0][1])):
        name = base_name(text)
        if name in target.imports or name in target.functions or defined_at_top(target.tree, name):
            return text, None
        import_line = import_line_for(analysis.files[sources[text]].tree, name)
        if import_line:
            return text, import_line
    return None


def base_name(text):
    """`auth.login_required` -> auth, `jwt_required()` -> jwt_required."""
    return text.split("(")[0].split(".")[0]


def defined_at_top(tree, name):
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name == name:
            return True
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return True
    return False


def import_line_for(tree, name):
    """The `from x import name` line from another file, if that file imports it
    with an absolute import (a relative one may mean something else elsewhere)."""
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            for alias in node.names:
                if (alias.asname or alias.name) == name:
                    as_part = " as " + alias.asname if alias.asname else ""
                    return "from " + node.module + " import " + alias.name + as_part
        if isinstance(node, ast.Import):
            for alias in node.names:
                if (alias.asname or alias.name) == name:
                    return "import " + alias.name + (" as " + alias.asname if alias.asname else "")
    return None


def import_insert_line(tree):
    """New imports go on the line after the last top-level import. With no
    imports, after the module docstring, else on line 1."""
    last = 0
    if tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(tree.body[0].value, ast.Constant) \
            and isinstance(tree.body[0].value.value, str):
        last = tree.body[0].end_lineno
    for node in tree.body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            last = node.end_lineno
    return last + 1


# ---------------------------------------------------------------------------
# sql_injection: placeholders in the SQL text, values passed separately
# ---------------------------------------------------------------------------

# The placeholder each database library expects. sqlite3 uses ?, the others %s.
PLACEHOLDERS = {
    "sqlite3": "?",
    "psycopg2": "%s", "psycopg": "%s", "pymysql": "%s", "MySQLdb": "%s", "mysql": "%s",
}

# A value may only become a placeholder where SQL expects a value: after one
# of these. Anywhere else (for example "SELECT * FROM " + table) it may be a
# table or column name, which a placeholder cannot replace.
VALUE_POSITION_ENDINGS = ("=", "<", ">", "(", ",")
VALUE_POSITION_WORDS = ("like", "is", "in", "values", "between", "and", "or", "not")


def fix_sql_injection(project_path, analysis, finding):
    found = sink_call(analysis, finding, sql_injection._sql_sink, sql_injection.SANITIZERS)
    if found is None:
        return "SecureFlow could not find the query of this finding."
    route, call = found
    if call.func.attr != "execute" or len(call.args) != 1 or call.keywords:
        return "The query already has more than one argument, so SecureFlow does not rewrite it."

    info = analysis.files[route.file_path]
    placeholder = placeholder_for(analysis, info)
    if placeholder is None:
        return ("SecureFlow could not tell which database library this file uses "
                "(sqlite3 uses ?, most others use %s), so it does not guess.")

    source = read_source(project_path, route.file_path)
    query = call.args[0]
    assignment = None
    if isinstance(query, ast.Name):
        # The query text was built on an earlier line: sql = "..." + name
        assignment = single_assignment(route.handler, query.id, call)
        if assignment is None:
            return "The query text is built in more than one place, so SecureFlow does not rewrite it."
        query = assignment.value

    parts = query_parts(query)
    if parts is None:
        return ("The query text is built in a way SecureFlow does not rewrite "
                "(it rewrites +, f-strings, % and .format() only).")
    built = parameterise(parts, placeholder)
    if isinstance(built, str):
        return built  # the reason it cannot be rewritten
    sql_text, values = built
    if assignment is not None and changed_between(route.handler, values, assignment, call):
        return "A value used in the query changes before the query runs, so SecureFlow does not rewrite it."

    value_texts = [ast.get_source_segment(source, value) for value in values]
    params = "(" + ", ".join(value_texts) + ("," if len(value_texts) == 1 else "") + ")"
    function = ast.get_source_segment(source, call.func)
    lines = source.splitlines()
    edits = []
    if assignment is None:
        new_call = function + "(" + python_string(sql_text) + ", " + params + ")"
        edits.append(replace_node(route.file_path, lines, call, new_call))
    else:
        edits.append(replace_node(route.file_path, lines, assignment.value, python_string(sql_text)))
        edits.append(replace_node(route.file_path, lines, call, function + "(" + call.args[0].id + ", " + params + ")"))
    return Fix("Pass the visitor's value separately with " + placeholder + " placeholders", edits)


def sink_call(analysis, finding, sink_checker, sanitizers, with_taint_check=False):
    """The route and the exact call node the taint rule reported, or None.

    Runs the same taint walk as the rule, so the fix rewrites exactly the call
    the rule found (the first unsafe one in the handler). With
    `with_taint_check`, also returns the rule's own check_taint(expression),
    which answers "does this come from the visitor?" as it stood at that call.
    """
    for route in analysis.routes:
        handler = route.handler
        if (route.file_path != finding["file_path"] or route.url_path != finding["url_path"]
                or not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef))
                or not handler.lineno <= finding["line_number"] <= handler.end_lineno):
            continue
        calls = []

        def remember(call, check_taint):
            source = sink_checker(call, check_taint)
            if source is not None:
                calls.append((call, check_taint))
            return source

        hit = find_tainted_sink(route, remember, sanitizers=sanitizers)
        if hit is not None and hit[0] == finding["line_number"]:
            call, check_taint = calls[-1]
            if with_taint_check:
                return route, call, check_taint
            return route, call
    return None


def placeholder_for(analysis, info):
    """? or %s, from the database library imported in this file, else in the
    project (only if the whole project uses one kind)."""
    def kinds(tree):
        found = set()
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top in PLACEHOLDERS:
                    found.add(PLACEHOLDERS[top])
        return found

    here = kinds(info.tree)
    if not here:
        here = set().union(*(kinds(other.tree) for other in analysis.files.values()))
    return here.pop() if len(here) == 1 else None


def single_assignment(handler, name, call):
    """The one `name = ...` before `call` in the handler, if the name is assigned
    exactly once and used only by this call. Else None."""
    assignments = [node for node in ast.walk(handler)
                   if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.For, ast.With))
                   and name in assigned_names(node)]
    uses = [node for node in ast.walk(handler)
            if isinstance(node, ast.Name) and node.id == name and isinstance(node.ctx, ast.Load)]
    if (len(assignments) == 1 and isinstance(assignments[0], ast.Assign) and len(assignments[0].targets) == 1
            and isinstance(assignments[0].targets[0], ast.Name) and len(uses) == 1
            and assignments[0].end_lineno < call.lineno):
        return assignments[0]
    return None


def assigned_names(node):
    targets = []
    if isinstance(node, ast.Assign):
        targets = node.targets
    elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.For)):
        targets = [node.target]
    elif isinstance(node, ast.With):
        targets = [item.optional_vars for item in node.items if item.optional_vars is not None]
    return {n.id for target in targets for n in ast.walk(target) if isinstance(n, ast.Name)}


def changed_between(handler, values, assignment, call):
    """True if a variable used in a value is assigned again between the line
    that builds the query and the line that runs it."""
    names = {n.id for value in values for n in ast.walk(value) if isinstance(n, ast.Name)}
    for node in ast.walk(handler):
        if (isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.For, ast.With))
                and assignment.end_lineno < node.lineno < call.lineno and names & assigned_names(node)):
            return True
    return False


def query_parts(node):
    """Split a query built from text and values into a list of parts: str for
    fixed text, an ast node for each value. None for any other shape."""
    # "..." + value + "..."
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = query_parts(node.left), query_parts(node.right)
        if left is None and not isinstance(node.left, ast.BinOp):
            left = [node.left]
        if right is None and not isinstance(node.right, ast.BinOp):
            right = [node.right]
        if left is None or right is None:
            return None
        return left + right
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    # f"... {value} ..."
    if isinstance(node, ast.JoinedStr):
        parts = []
        for piece in node.values:
            if isinstance(piece, ast.Constant):
                parts.append(piece.value)
            elif isinstance(piece, ast.FormattedValue) and piece.conversion == -1 and piece.format_spec is None:
                parts.append(piece.value)
            else:
                return None
        return parts
    # "... %s ..." % value   or   % (a, b)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and is_text(node.left):
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        pieces = node.left.value.split("%s")
        if "%" in "".join(pieces) or len(pieces) != len(values) + 1:
            return None  # other % codes, or a different number of values
        return interleave(pieces, values)
    # "... {} ...".format(value)
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
            and is_text(node.func.value) and not node.keywords):
        pieces = node.func.value.value.split("{}")
        if any(c in "".join(pieces) for c in "{}") or len(pieces) != len(node.args) + 1:
            return None  # named or numbered fields
        return interleave(pieces, node.args)
    return None


def is_text(node):
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def interleave(pieces, values):
    parts = [pieces[0]]
    for value, piece in zip(values, pieces[1:]):
        parts += [value, piece]
    return parts


def parameterise(parts, placeholder):
    """Turn the parts into (sql text with placeholders, list of value nodes),
    or a string with the reason it cannot be done safely."""
    # Join neighbouring fixed texts first: "a" + "b" is one piece of text.
    merged = []
    for part in parts:
        if isinstance(part, str) and merged and isinstance(merged[-1], str):
            merged[-1] += part
        else:
            merged.append(part)
    texts = [part if isinstance(part, str) else None for part in merged]
    values = []
    for index, part in enumerate(merged):
        if isinstance(part, str):
            continue
        before = texts[index - 1] if index > 0 and texts[index - 1] is not None else ""
        after = texts[index + 1] if index + 1 < len(texts) and texts[index + 1] is not None else ""
        if (index > 0 and not isinstance(merged[index - 1], str)
                or index + 1 < len(merged) and not isinstance(merged[index + 1], str)):
            return "Two values are joined directly together in the query, so SecureFlow does not rewrite it."
        # '...' around the value were the quotes of an SQL string: the
        # placeholder replaces them, so they go.
        if before.endswith("'") and after.startswith("'"):
            before, after = before[:-1], after[1:]
        elif before.endswith("'") or after.startswith("'"):
            return ("The value is only part of a quoted SQL text (for example a LIKE pattern), "
                    "so SecureFlow does not rewrite it.")
        # An odd number of quotes so far means we are inside an SQL string.
        if ("".join(texts[:max(index - 1, 0)]) + before).count("'") % 2 == 1:
            return "The value sits inside a quoted SQL text, so SecureFlow does not rewrite it."
        if not in_value_position(before):
            return "The value may be a table or column name, which a placeholder cannot replace."
        if index > 0:
            texts[index - 1] = before
        if index + 1 < len(texts):
            texts[index + 1] = after
        texts[index] = placeholder
        values.append(part)
    sql_text = "".join(texts)
    original_text = "".join(part for part in merged if isinstance(part, str))
    if placeholder in original_text or (placeholder == "%s" and "%" in original_text):
        return "The query text already contains " + placeholder + ", so SecureFlow does not rewrite it."
    return sql_text, values


def in_value_position(before):
    text = before.rstrip()
    if text.endswith(VALUE_POSITION_ENDINGS):
        return True
    words = text.lower().split()
    return bool(words) and words[-1] in VALUE_POSITION_WORDS


def python_string(text):
    """The SQL text as a Python string literal, in double quotes."""
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n") + '"'


def read_source(project_path, file_path):
    with open(os.path.join(project_path, file_path), encoding="utf-8") as handle:
        return handle.read()


def replace_node(file_path, lines, node, new_text):
    """An edit that replaces the code of `node` with `new_text`, keeping what is
    before and after it on its first and last line. A node written over several
    lines becomes one line.

    ast gives columns as UTF-8 byte offsets, so the lines are cut as bytes.
    """
    first = lines[node.lineno - 1].encode("utf-8")
    last = lines[node.end_lineno - 1].encode("utf-8")
    new_line = (first[:node.col_offset].decode("utf-8") + new_text
                + last[node.end_col_offset:].decode("utf-8"))
    return edit(file_path, node.lineno, node.end_lineno - node.lineno + 1, [new_line])


# ---------------------------------------------------------------------------
# command_injection: a list of arguments, with no shell
# ---------------------------------------------------------------------------

# Characters that mean something to the shell. A command whose fixed text has
# one of these used shell features (pipes, redirects, variables, wildcards,
# quotes), which a list of arguments would not reproduce, so it is not rewritten.
SHELL_CHARACTERS = set("|&;<>()$`\\\"'*?[]#~=%{}!\n")


def fix_command_injection(project_path, analysis, finding):
    found = sink_call(analysis, finding, command_injection._command_sink, command_injection.SANITIZERS)
    if found is None:
        return "SecureFlow could not find the command of this finding."
    route, call = found
    name = _call_name(call.func)
    source = read_source(project_path, route.file_path)
    lines = source.splitlines()

    if name == "os.system":
        # os.system returns the exit code. subprocess.run returns something
        # else, so the call is only replaced when nothing uses its result.
        if not is_bare_statement(route.handler, call):
            return ("The result of os.system is used, and subprocess.run returns something different, "
                    "so SecureFlow does not replace it.")
        if len(call.args) != 1 or call.keywords:
            return "This os.system call has unusual arguments, so SecureFlow does not rewrite it."
        command = call.args[0]
    elif name in command_injection.SUBPROCESS_SINKS:
        command = call.args[0]
        if isinstance(command, (ast.List, ast.Tuple)):
            if len(command.elts) != 1:
                return "The command list has several parts and shell=True, so SecureFlow does not rewrite it."
            command = command.elts[0]
    else:
        return ("os.popen returns a stream that a subprocess call would replace with something different, "
                "so SecureFlow does not rewrite it.")

    if isinstance(command, ast.Name):
        return "The command is built on another line, so SecureFlow does not rewrite it."
    parts = query_parts(command)
    if parts is None and isinstance(command, (ast.BinOp, ast.JoinedStr, ast.Call)) \
            and not (isinstance(command, ast.Call) and is_visitor_read(command)):
        return ("The command is built in a way SecureFlow does not rewrite "
                "(it rewrites +, f-strings, % and .format() only).")
    arguments = command_arguments(parts or [command])
    if isinstance(arguments, str):
        return arguments
    argument_list = "[" + ", ".join(python_string(arg) if isinstance(arg, str) else ast.get_source_segment(source, arg)
                                    for arg in arguments) + "]"

    edits = []
    if name == "os.system":
        new_call = "subprocess.run(" + argument_list + ")"
        info = analysis.files[route.file_path]
        if not imports_module(info.tree, "subprocess"):
            edits.append(edit(route.file_path, import_insert_line(info.tree), 0, ["import subprocess"]))
        title = "Run the command as a list of arguments with subprocess.run, with no shell"
    else:
        # Same function, so the result is the same kind; only shell=True goes.
        rest = [ast.get_source_segment(source, arg) for arg in call.args[1:]]
        rest += [ast.get_source_segment(source, keyword) for keyword in call.keywords if keyword.arg != "shell"]
        new_call = ast.get_source_segment(source, call.func) + "(" + ", ".join([argument_list] + rest) + ")"
        title = "Pass the command as a list of arguments and remove shell=True"
    edits.append(replace_node(route.file_path, lines, call, new_call))
    return Fix(title, edits)


def is_visitor_read(call):
    """True for request.args.get(...) and similar: the whole command comes from the visitor."""
    return isinstance(call.func, ast.Attribute) and "request" in ast.unparse(call.func)


def is_bare_statement(handler, call):
    """True if the call is a statement of its own, so nothing uses its result."""
    return any(isinstance(node, ast.Expr) and node.value is call for node in ast.walk(handler))


def imports_module(tree, module):
    """True if the file has `import <module>` at the top level."""
    return any(isinstance(node, ast.Import) and any(alias.name == module and alias.asname is None
                                                    for alias in node.names)
               for node in tree.body)


def command_arguments(parts):
    """Turn the command's parts into a list of arguments: str for fixed words,
    an ast node for each visitor value. Or a string with the reason it cannot."""
    for part in parts:
        if isinstance(part, str) and SHELL_CHARACTERS & set(part):
            return ("The command uses shell features (such as pipes, quotes, variables or wildcards), "
                    "which a list of arguments would not keep, so SecureFlow does not rewrite it.")
    arguments = []
    for index, part in enumerate(parts):
        if isinstance(part, str):
            arguments += part.split()
            continue
        before = parts[index - 1] if index > 0 else ""
        after = parts[index + 1] if index + 1 < len(parts) else ""
        if not isinstance(before, str) or not isinstance(after, str):
            return "Two values are joined directly together in the command, so SecureFlow does not rewrite it."
        # The value must be a whole word: spaces on both sides (or the end).
        if (before and not before[-1].isspace()) or (after and not after[0].isspace()):
            return ("The value is glued to other text in the command (for example --name=value), "
                    "so SecureFlow does not rewrite it.")
        arguments.append(part)
    if not arguments or not isinstance(arguments[0], str):
        return "The visitor chooses the program itself, which no rewrite can make safe."
    return arguments


# ---------------------------------------------------------------------------
# path_traversal: clean the visitor's value with secure_filename
# ---------------------------------------------------------------------------

def fix_path_traversal(project_path, analysis, finding):
    found = sink_call(analysis, finding, path_traversal._path_sink, path_traversal.SANITIZERS,
                      with_taint_check=True)
    if found is None:
        return "SecureFlow could not find the file operation of this finding."
    route, call, check_taint = found
    name = _call_name(call.func)
    path = call.args[1] if name in path_traversal.SECOND_ARG_SINKS else call.args[0]

    if isinstance(path, ast.Name) and not check_taint_is_direct(path, route):
        # The path was built on an earlier line: full_path = os.path.join(...)
        assignment = single_assignment(route.handler, path.id, call)
        if assignment is None:
            return "The file path is built in more than one place, so SecureFlow does not rewrite it."
        path = assignment.value

    values = visitor_parts_of_path(path, check_taint)
    if isinstance(values, str):
        return values
    for value in values:
        if isinstance(value, ast.Name) and is_path_converter(route, value.id):
            return ("The URL lets the visitor choose sub-folders (<path:" + value.id + ">). secure_filename "
                    "would remove them, so SecureFlow does not change it. Use werkzeug's safe_join instead.")

    lines = read_lines(project_path, route.file_path)
    edits = []
    info = analysis.files[route.file_path]
    if "secure_filename" not in info.imports and not defined_at_top(info.tree, "secure_filename"):
        edits.append(edit(route.file_path, import_insert_line(info.tree), 0,
                          ["from werkzeug.utils import secure_filename"]))
    edits.append(wrap_nodes(route.file_path, lines, values, "secure_filename(", ")"))
    return Fix("Clean the visitor's file name with secure_filename", edits)


def check_taint_is_direct(name_node, route):
    """True if the name is a URL variable itself (so there is no line that builds it)."""
    return name_node.id in {argument.arg for argument in route.handler.args.args}


def visitor_parts_of_path(path, check_taint):
    """The parts of the path expression that come from the visitor, or a reason.

    Reads a plain value, os.path.join(...), and text joined with +, f-strings,
    % or .format(). Fixed parts (folder names, variables the visitor does not
    control) are left alone.
    """
    if isinstance(path, ast.Call) and _call_name(path.func) in ("os.path.join", "path.join", "join"):
        candidates = list(path.args)
    elif isinstance(path, (ast.BinOp, ast.JoinedStr)) or (
            isinstance(path, ast.Call) and isinstance(path.func, ast.Attribute) and path.func.attr == "format"):
        parts = query_parts(path)
        if parts is None:
            return "The file path is built in a way SecureFlow does not rewrite."
        candidates = [part for part in parts if not isinstance(part, str)]
    else:
        candidates = [path]
    values = [candidate for candidate in candidates if check_taint(candidate) is not None]
    if not values:
        return "SecureFlow could not tell which part of the file path comes from the visitor."
    return values


def is_path_converter(route, name):
    return "<path:" + name + ">" in route.url_path


def wrap_nodes(file_path, lines, nodes, prefix, suffix):
    """One edit that puts prefix/suffix around each node, keeping everything
    else on those lines exactly as it is. Columns are UTF-8 byte offsets."""
    first = min(node.lineno for node in nodes)
    last = max(node.end_lineno for node in nodes)
    block = [line.encode("utf-8") for line in lines[first - 1:last]]
    # Insert from the end backwards, so earlier offsets stay right.
    inserts = []
    for node in nodes:
        inserts.append((node.end_lineno, node.end_col_offset, suffix))
        inserts.append((node.lineno, node.col_offset, prefix))
    for line_number, column, text in sorted(inserts, reverse=True):
        row = line_number - first
        block[row] = block[row][:column] + text.encode("utf-8") + block[row][column:]
    return edit(file_path, first, last - first + 1, [row.decode("utf-8") for row in block])


# ---------------------------------------------------------------------------
# template_injection: a fixed template, the value passed in by name
# ---------------------------------------------------------------------------

def fix_template_injection(project_path, analysis, finding):
    found = sink_call(analysis, finding, template_injection._template_sink, template_injection.SANITIZERS)
    if found is None:
        return "SecureFlow could not find the template of this finding."
    route, call = found
    if _call_name(call.func) not in ("render_template_string", "flask.render_template_string"):
        return ("The visitor's value goes into Template(...) or from_string(...), and the values are given "
                "to .render() somewhere else, so SecureFlow does not rewrite it.")
    if len(call.args) != 1:
        return "This render_template_string call has unusual arguments, so SecureFlow does not rewrite it."

    source = read_source(project_path, route.file_path)
    template = call.args[0]
    assignment = None
    if isinstance(template, ast.Name):
        assignment = single_assignment(route.handler, template.id, call)
        if assignment is None:
            return "The template text is built in more than one place, so SecureFlow does not rewrite it."
        template = assignment.value
    parts = query_parts(template)
    if parts is None:
        return ("The template text is built in a way SecureFlow does not rewrite "
                "(it rewrites +, f-strings, % and .format() only).")

    taken = {keyword.arg for keyword in call.keywords}
    texts, keywords = [], []
    reused = {}  # value's code -> its template variable name
    for part in parts:
        if isinstance(part, str):
            texts.append(part)
            continue
        if inside_template_tag("".join(texts)):
            return "The value sits inside a {{ }} or {% %} tag, so SecureFlow does not rewrite it."
        code = ast.get_source_segment(source, part)
        if code in reused:  # the same value twice: one variable is enough
            texts.append("{{ " + reused[code] + " }}")
            continue
        base = part.id if isinstance(part, ast.Name) else "value"
        name, number = base, 2
        while name in taken:  # value, value2, value3, ...
            name, number = base + str(number), number + 1
        taken.add(name)
        reused[code] = name
        texts.append("{{ " + name + " }}")
        keywords.append(name + "=" + code)
    if assignment is not None and changed_between(route.handler, [p for p in parts if not isinstance(p, str)],
                                                  assignment, call):
        return "A value used in the template changes before it is shown, so SecureFlow does not rewrite it."

    lines = source.splitlines()
    old_keywords = [ast.get_source_segment(source, keyword) for keyword in call.keywords]
    function = ast.get_source_segment(source, call.func)
    new_template = python_string("".join(texts))
    edits = []
    if assignment is None:
        edits.append(replace_node(route.file_path, lines, call,
                                  function + "(" + ", ".join([new_template] + old_keywords + keywords) + ")"))
    else:
        edits.append(replace_node(route.file_path, lines, assignment.value, new_template))
        edits.append(replace_node(route.file_path, lines, call,
                                  function + "(" + ", ".join([call.args[0].id]
                                                             + old_keywords + keywords) + ")"))
    return Fix("Keep the template fixed and pass the visitor's value in as a variable", edits)


def inside_template_tag(text):
    """True if the text so far has opened a {{ or {% tag that is not closed yet."""
    return text.count("{{") > text.count("}}") or text.count("{%") > text.count("%}")


# ---------------------------------------------------------------------------
# hardcoded_secret: read the value from the environment
# ---------------------------------------------------------------------------

def fix_hardcoded_secret(project_path, analysis, finding):
    info = analysis.files.get(finding["file_path"])
    if info is None:
        return "SecureFlow could not read this file."
    found = secret_value_at(info.tree, finding["line_number"])
    if found is None:
        return "SecureFlow could not find the secret on this line."
    target, name, value_node = found
    if isinstance(target, ast.Subscript) and isinstance(target.value, ast.Attribute) \
            and target.value.attr == "environ":
        return ("This line sets an environment variable in the code. Delete it and set " + name
                + " outside the code instead (for example in a .env file that git ignores).")
    variable = "_".join(secrets.name_words(name)).upper()
    lines = read_lines(project_path, finding["file_path"])
    edits = []
    if not imports_module(info.tree, "os"):
        edits.append(edit(finding["file_path"], import_insert_line(info.tree), 0, ["import os"]))
    edits.append(replace_node(finding["file_path"], lines, value_node, 'os.environ["' + variable + '"]'))
    return Fix("Read " + variable + " from the environment (the app will then need " + variable
               + " to be set before it starts)", edits)


def secret_value_at(tree, line_number):
    """(target, name, value node) of the secret the rule flags on this line, or None.

    Uses the rule's own tests (secrets.target_names and secrets.reason), so
    the fix changes exactly the value the rule reported.
    """
    for node in ast.walk(tree):
        pairs = []
        if isinstance(node, ast.Assign):
            pairs = [(target, node.value) for target in node.targets]
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            pairs = [(node.target, node.value)]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr in secrets.CONFIG_METHODS:
            for keyword in node.keywords:
                text = secrets.string_value(keyword.value)
                if keyword.arg and text is not None and keyword.value.lineno == line_number \
                        and secrets.reason(keyword.arg, text):
                    return None, keyword.arg, keyword.value
        for target, value in pairs:
            text = secrets.string_value(value)
            names = secrets.target_names(target)
            if text is not None and names and node.lineno == line_number and secrets.reason(names[1], text):
                return target, names[1], value
    return None


# ---------------------------------------------------------------------------
# env_file_not_ignored: add the file to .gitignore
# ---------------------------------------------------------------------------

def fix_env_file(project_path, analysis, finding):
    env_path = finding["file_path"]  # for example ".env" or "config/.env.local"
    gitignore = os.path.join(project_path, ".gitignore")
    old_text = ""
    if os.path.isfile(gitignore):
        with open(gitignore, encoding="utf-8", errors="replace") as handle:
            old_text = handle.read()
    # A path with a slash is matched from the project folder; a bare name in
    # any folder. Both are what a developer would write by hand.
    new_line = env_path

    # Check with the rule's own .gitignore reader that git would now ignore
    # the file. A .gitignore in a sub-folder could still take it back with "!".
    folder = env_path.rsplit("/", 1)[0] if "/" in env_path else ""
    nested, _found = env_file.read_gitignores(project_path, folder)
    nested = [line for line in nested if line.source != ".gitignore"]
    root = env_file.parse_gitignore(old_text + ("\n" if old_text and not old_text.endswith("\n") else "") + new_line,
                                    ".gitignore", "")
    status, _put_back = env_file.ignore_status(env_path, root + nested)
    if status != "ignored":
        return ("A .gitignore in a sub-folder takes this file back with a \"!\" line, so adding it to the "
                "main .gitignore would not help. Remove that \"!\" line instead.")

    lines = old_text.splitlines()
    edits = [edit(".gitignore", len(lines) + 1, 0, [new_line])]
    title = ("Add " + env_path + " to .gitignore" if old_text or os.path.isfile(gitignore)
             else "Create .gitignore with " + env_path + " in it")
    return Fix(title, edits)


# ---------------------------------------------------------------------------
# missing_role_check: copy a role decorator the project already uses
# ---------------------------------------------------------------------------

def fix_missing_role_check(project_path, analysis, finding):
    route = route_of(analysis, finding)
    if route is None:
        return "SecureFlow could not find the route of this finding."
    handler = route.handler
    if not isinstance(handler, (ast.FunctionDef, ast.AsyncFunctionDef)) or not written_with_decorator(route):
        return "This route is registered with add_url_rule, so there is no decorator line to add the role check to."
    lines = read_lines(project_path, route.file_path)
    # A role decorator above the route decorator is ignored by Flask: move it below.
    misplaced = [decorator for decorator in route.decorators_above
                 if protection_label(decorator) and any(word in ast.unparse(decorator).lower() for word in ROLE_WORDS)]
    if misplaced:
        indent = indent_of(lines[handler.lineno - 1])
        edits, moved = [], []
        for decorator in misplaced:
            first, last = decorator.lineno - 1, decorator.end_lineno
            if not lines[first].lstrip().startswith("@"):
                return "The misplaced role decorator is not on a line of its own, so SecureFlow cannot move it."
            edits.append(edit(route.file_path, decorator.lineno, last - first, []))
            moved += [indent + line.strip() for line in lines[first:last]]
        edits.append(edit(route.file_path, handler.lineno, 0, moved))
        return Fix("Move " + ", ".join("@" + ast.unparse(d) for d in misplaced) + " below the route decorator", edits)

    choice = login_decorator_to_copy(analysis, route, want_role=True)
    if choice is None:
        return ("SecureFlow did not find a role decorator (such as @admin_required) on your other routes to copy. "
                "Which role may open this page, and how your app stores the role, is your decision, "
                "so SecureFlow does not guess.")
    text, import_line = choice
    edits = []
    if import_line:
        edits.append(edit(route.file_path, import_insert_line(analysis.files[route.file_path].tree), 0, [import_line]))
    edits.append(edit(route.file_path, handler.lineno, 0, [indent_of(lines[handler.lineno - 1]) + "@" + text]))
    return Fix("Add @" + text + " to this route, as on your other admin routes", edits)


def fix_missing_ownership_check(project_path, analysis, finding):
    """Advice only (agreed for FYP-1): the right check depends on how the app
    stores the logged-in user and which column holds the owner."""
    return ("Which records a user may open depends on how your app stores the logged-in user "
            "and which column holds the owner, so SecureFlow gives advice instead of changing the code.")


FIX_BUILDERS = {
    "missing_login": fix_missing_login,
    "missing_role_check": fix_missing_role_check,
    "missing_ownership_check": fix_missing_ownership_check,
    "sql_injection": fix_sql_injection,
    "command_injection": fix_command_injection,
    "path_traversal": fix_path_traversal,
    "template_injection": fix_template_injection,
    "hardcoded_secret": fix_hardcoded_secret,
    "env_file_not_ignored": fix_env_file,
}
