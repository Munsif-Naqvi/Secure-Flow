# Fix suggestions (SRS 4.9, FYP-1 part)

Status: in progress. Step 1 (engine, `missing_login`) and step 2 (extension preview and Apply) are built. The list of supported types below (TBD-8) was chosen by Munsif on 23 December 2026: seven types get an Apply button; `missing_role_check` gets one only when the project has a role check to copy; `missing_ownership_check` gets advice only.

## The idea in one paragraph
Every fix comes from a fixed rule for its problem type. Nothing is sent online and no AI writes code. A fix **copies what the project already does**: the missing-login fix adds the login decorator the project already uses on its other routes, instead of inventing one. When there is nothing safe to copy, SecureFlow says "No automatic fix for this one" and gives plain advice (FIX-8). Correct over clever: no fix is better than a wrong one.

## Who does what
- **Engine** (`engine/secureflow/fixes.py`) works out the change. It already has the parsed code and the exact lines.
  `python engine/main.py --suggest-fix <project_folder> <file_path> <line_number> <problem_type>` scans again, finds that finding and prints the suggestion as JSON. It never writes a file.
- **Extension** (`extension/src/fixSuggestion.ts`, `fixEdits.ts`) offers "Suggest fix" on every card of the latest scan in the results view and as "SecureFlow: Suggest a fix" in the lightbulb on an underline. It shows the change as a side-by-side preview (FIX-2), writes it only when the developer clicks **Apply fix** (FIX-3), as one undo step (FIX-5), refuses when the file changed since the scan (FIX-9), then scans again. Re-testing live after a fix is FYP-2, so in FYP-1 the button is "Apply fix", not "Apply fix and re-test".
  - The preview is VS Code's own side-by-side diff: the file now on the left, the file after the fix on the right (a read-only document kept in memory). A dialog asks "Apply this fix?" with the change count and the advice. Cancel closes the preview and writes nothing.
  - When no rule fits, a dialog says "No automatic fix for this one", with the reason and the advice, and a "Copy advice" button (FIX-8). The button is always shown, because only the engine can tell whether a rule fits.
  - The only other place the extension writes the developer's files is "Mark as public".

The findings schema (`docs/04-findings.schema.json`) is not changed: the suggestion is asked for separately, when the developer opens a finding.

## The suggestion format
```json
{
  "fix_format_version": "1.0",
  "file_path": "app.py",
  "line_number": 190,
  "problem_type": "missing_login",
  "status": "fix_available",
  "title": "Add @login_required to this route",
  "reason": "",
  "advice": "Add a login check to this route, ...",
  "edits": [
    {"file_path": "app.py", "line": 191, "remove": 0, "insert": ["@login_required"]}
  ]
}
```
- `status`: `fix_available`, `no_automatic_fix` (then `reason` says why and `edits` is empty) or `finding_not_found` (the code changed since the scan; scan again).
- `advice` is always filled, so "Copy fix" and the report can use it.
- An edit means: at line `line` (counted from 1), remove `remove` lines and put the `insert` lines in their place. All line numbers refer to the file as it is before any edit, and edits never overlap. Whole lines are replaced, so every other line keeps its comments and formatting (FIX-4).

## Rules
### missing_login
1. **Login decorator above the route decorator** (Flask ignores it): move it to just above the `def` line.
2. Otherwise add a login decorator just above the `def` line (below every other decorator, so below the route decorator). The decorator is copied from the project's other routes: one in the same file first, then the most used one. Decorators that check a role (`admin`, `role`, `permission`, `superuser`, `moderator` in the name) are not copied onto an ordinary route.
3. The decorator's name must work in this file: it is defined or imported there already, or another file imports it with an absolute `from x import name`, and that line is copied in after the file's last import.
4. **No automatic fix** when no route in the project uses a login decorator (SecureFlow does not guess which one the app uses), or when the route is registered with `add_url_rule` (there is no decorator line, and the function may be used elsewhere).

Test: `engine/tests/test_fixes.py`, fixture `engine/tests/fixtures/fix_login_app`. Every fix is applied to a copy, the file must still parse, and a new scan must no longer report the finding while every other finding stays.

**Note for the panel:** after a login fix, the ownership rule may report the same route for the first time, because it only looks at logged-in routes. In `app_04_blog`, fixing `/post/delete/<int:post_id>` reveals that any logged-in user can delete any post. This is correct, not a fault of the fix, and the preview should say so.

## The other types (agreed list, not built yet)
| Type | Fix |
|---|---|
| `sql_injection` | Text built with `+` or an f-string becomes `?` placeholders, values passed separately |
| `command_injection` | `os.system("ping " + host)` becomes `subprocess.run(["ping", host])`, only when the command has no shell symbols |
| `path_traversal` | `send_file(os.path.join(folder, name))` becomes `send_from_directory(folder, name)` |
| `template_injection` | `render_template_string("Hello " + name)` becomes `render_template_string("Hello {{ name }}", name=name)` |
| `hardcoded_secret` | The string becomes `os.environ["SECRET_KEY"]` (name from the variable), plus a warning to change the old secret |
| `env_file_not_ignored` | Add `.env` to `.gitignore` (made if missing), plus `git rm --cached` advice |
| `missing_role_check` | Only when the project already has a role decorator or role check to copy; otherwise advice |
| `missing_ownership_check` | Advice and a snippet to copy only |
