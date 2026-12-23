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

from secureflow.protections import protection_label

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


def login_decorator_to_copy(analysis, route):
    """Pick the login decorator the project already uses on other routes.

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
            if any(word in text.lower() for word in ROLE_WORDS):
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


FIX_BUILDERS = {
    "missing_login": fix_missing_login,
}
