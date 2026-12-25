# Fix suggestions (SRS 4.9, FYP-1 part)

Status: in progress. Built: step 1 (engine, `missing_login`), step 2 (extension preview and Apply), step 3 (`sql_injection`), step 4 (`command_injection`), step 5 (`path_traversal`), step 6 (`template_injection`), step 7 (`hardcoded_secret`), step 8 (`env_file_not_ignored`), step 9 (`missing_role_check` copy-only, `missing_ownership_check` advice-only). All nine finding types are covered. The list of supported types below (TBD-8) was chosen by Munsif on 23 December 2026: seven types get an Apply button; `missing_role_check` gets one only when the project has a role check to copy; `missing_ownership_check` gets advice only.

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

### sql_injection
The fix rewrites the query so the visitor's value is passed separately: `db.execute("... WHERE title = '" + q + "'")` becomes `db.execute("... WHERE title = ?", (q,))`.

1. **Find the call.** The finding sits on the line of the risky `.execute(...)`. The fix runs the same taint walk as the rule (`taint.find_tainted_sink`) and keeps the exact call node it reports, so it rewrites the same call the rule found.
2. **Check the call.** Only `.execute(query)` with one argument. A query in a variable (`sql = ...; execute(sql)`) is followed back to its line only if the variable is set once, used once, and no value in it changes between the two lines. Then both lines are rewritten.
3. **Split the query** into fixed text and values. Four shapes are read: `+`, f-strings (no `!r` or `:format`), `"...%s..." % values` (only `%s`), and `"...{}...".format(values)` (only `{}`). Anything else: no fix.
4. **Make each value a placeholder.** Quotes right around a value (`'` + q + `'`) were an SQL string, so they go. No fix when:
   - the value is only part of a quoted text, for example a `LIKE '%...%'` pattern;
   - it does not follow `=`, `<`, `>`, `(`, `,` or a word such as `LIKE`, `IN`, `VALUES`, `AND`: it may be a table or column name, which a placeholder cannot replace;
   - two values touch each other, or the text already holds a placeholder.
5. **Pick the placeholder** from the database library the file imports: `?` for `sqlite3`, `%s` for `psycopg2`, `psycopg`, `pymysql`, `MySQLdb`, `mysql`. With none in the file, the project's only one. Unknown or mixed: no fix (SecureFlow does not guess).
6. **Write the line.** The values keep their original code text (`data["title"]`). Everything before and after the call on its line stays (`rows = ... .fetchall()`). A call written over several lines becomes one line. Columns from `ast` are UTF-8 byte offsets, so lines are cut as bytes.

Tests: `test_fixes.py`, fixtures `sqli_app` (all 11 flagged queries are fixed), `fix_sqli_app` (two values, several lines, and the three refusals) and `fix_sqli_pg` (`%s`).

### command_injection
The fix runs the command as a list of arguments with no shell: `os.system("ping -c 1 " + host)` becomes `subprocess.run(["ping", "-c", "1", host])`. With no shell, the visitor's value is one argument and can never start a second command.

1. **Find the call** with the rule's own taint walk, as for SQL.
2. **Which call:**
   - `subprocess.run/Popen/call/check_call/check_output(..., shell=True)`: same function, the command becomes a list and `shell=True` goes. Other arguments stay. The result is the same kind as before. A command list with one string (`["echo " + x]`) is read as that string.
   - `os.system(...)` only when it is a statement of its own. It becomes `subprocess.run([...])` and `import subprocess` is added if the file lacks it. When its exit code is used, no fix: `subprocess.run` returns something else.
   - `os.popen(...)`: no fix, it returns a stream that a rewrite would change.
3. **Split the command** into text and values with the same `query_parts` as the SQL fix, then split the text into words on spaces.
4. **No fix when:** the text holds a shell character (`| & ; < > ( ) $ `` ` `` \ " ' * ? [ ] # ~ = % { } !` or a new line), because the command used shell features a list would not keep; a value is glued to other text (`"@" + host`); two values touch; the visitor chooses the program itself; or the command is built on another line.

Why not `shlex.quote(value)`? It keeps the shell, and it only protects Unix shells: on Windows `os.system` uses `cmd.exe`, where it does not help. A list with no shell is safe on both.

Tests: fixtures `cmdi_app` (5 of 6 flagged commands fixed; `os.popen` refused) and `fix_cmdi_app` (adding the import, and four refusals), plus corpus `app_01_ecommerce` `/ping`.

### path_traversal
The fix cleans the visitor's part of the path with `secure_filename(...)` (from `werkzeug.utils`, which comes with Flask): `send_file(os.path.join("files", name))` becomes `send_file(os.path.join("files", secure_filename(name)))`. `secure_filename` turns `../../etc/passwd` into `etc_passwd`, so the name can no longer climb out of the folder.

1. **Find the call** with the rule's own taint walk. `sink_call(..., with_taint_check=True)` also hands back the rule's `check_taint`, so the fix can ask "does this part come from the visitor?" exactly as the rule would.
2. **Find the path:** the first argument, or the second for `send_from_directory`. A path in a variable is followed back to its one assignment, as for SQL.
3. **Find the visitor's parts:** the arguments of `os.path.join(...)`, or the values of `+`, f-strings, `%` and `.format()` (`query_parts`), or the whole path. Only the parts `check_taint` marks are wrapped; folder names and the developer's own variables stay.
4. **Write:** each part gets `secure_filename(` and `)` around it, by inserting text at its byte columns (`wrap_nodes`); nothing else on the line moves. `from werkzeug.utils import secure_filename` is added if the file lacks it.
5. **No fix when:** the URL uses `<path:name>`, which means sub-folders are wanted and `secure_filename` would remove them (advice: `safe_join`); or the path is built in more than one place.

Why not `send_from_directory`? Maheen's rule flags its file name argument too, so the scan after the fix would still report it. The fix must agree with the rule. (`send_from_directory` is in fact safe; whether the rule should accept it is for both students to decide.)

Tests: fixtures `path_app` (4 of 5 flagged paths fixed; `<path:subpath>` refused) and `fix_path_app` (only the visitor's part wrapped, the import added, an f-string, one refusal), plus corpus `app_03_idor` `/download`.

### template_injection
The fix keeps the template text fixed and passes the visitor's value in as a variable: `render_template_string("<h3>Hello " + name + "</h3>")` becomes `render_template_string("<h3>Hello {{ name }}</h3>", name=name)`. Jinja2 treats a variable as data, so `{{ 7*7 }}` typed by a visitor is shown as text, not run.

1. **Find the call** with the rule's own taint walk.
2. **Only `render_template_string(template, ...)`** with one positional argument. Its other keywords are kept. `Template(...)` and `env.from_string(...)` get advice only: their values are given to `.render()` on another line.
3. **Split the template** with `query_parts` (a template in a variable is followed back to its one assignment, as for SQL).
4. **Each value becomes `{{ name }}`** plus `name=<value's code>`. A plain variable keeps its own name; anything else is `value`, `value2`, ... A name already used by a keyword gets a number. The same value used twice becomes one variable.
5. **No fix when** the value sits inside a `{{ }}` or `{% %}` tag (it was template code on purpose), or the template is built in more than one place.

Side effect to know: Flask escapes HTML in variables of `render_template_string`, so a value that held HTML on purpose is now shown as text. That also closes an XSS hole.

Tests: fixtures `ssti_app` (2 of 4 flagged templates fixed; `Template` and `from_string` refused) and `fix_ssti_app` (a request read named `value`, an existing keyword kept, a variable with a repeated value, a value inside `{{ }}` refused), plus corpus `app_02_admin_cms` `/greet`.

### hardcoded_secret
The fix reads the value from the environment instead: `app.secret_key = "my-real-key-123"` becomes `app.secret_key = os.environ["SECRET_KEY"]`, and `import os` is added if the file lacks it.

1. **Find the value** on the finding's line with the rule's own tests (`secrets.target_names`, `secrets.reason`), so the fix changes exactly the string the rule reported. All forms of the rule are covered: a name, `app.secret_key`, `app.config["X"]`, an annotated name, and keywords of `app.config.update(...)` / `from_mapping(...)`.
2. **Name the variable** after the setting, in capitals with underscores: `secret_key` gives `SECRET_KEY`, `dbPassword` gives `DB_PASSWORD`. An AWS-looking key keeps its variable's name (`service_id` gives `SERVICE_ID`).
3. **Write:** only the string is replaced (`replace_node`); the left-hand side stays.
4. **No fix** for `os.environ["X"] = "..."`: the code sets the variable itself, so the advice is to delete the line and set it outside the code.

`os.environ["X"]` (not `.get`) on purpose: if the variable is missing, the app stops at start with a clear `KeyError` instead of running with no secret. The preview title says the app will need the variable. The advice also says the old value stays in git history and must be replaced. The suggestion never contains the secret (tested).

Tests: all 7 flagged secrets in `secrets_app`, the one in each of the 5 corpus apps (3 of them get `import os` added), and the `os.environ` refusal.

### env_file_not_ignored
The fix adds the file to the project's main `.gitignore`, as its last line, and creates `.gitignore` when there is none. The line is the file's path: `.env` for a file in the project folder (git then ignores `.env` in every folder), `config/.env` for one in a sub-folder (a path with a slash is matched from the project folder).

1. **The edit is not in the finding's file.** The finding points at `.env` line 1; the edit is in `.gitignore`. The extension creates the file when it is missing (the left side of the preview is then an empty page).
2. **Last line wins.** Git reads `.gitignore` top to bottom and the last matching line decides, so a new last line beats an earlier `!.env`.
3. **Checked with the rule's own reader** (`env_file.parse_gitignore`, `read_gitignores`, `ignore_status`): the fix works out the new `.gitignore`, adds the `.gitignore` files of sub-folders, and asks whether git would now ignore the file.
4. **No fix when** a `.gitignore` in a sub-folder takes the file back with `!`: it is read after the main one, so the new line would not help. The advice says which line to remove.

The advice also says: if the file was already committed, `git rm --cached .env`, commit, and change every secret in it. SecureFlow does not read git's history, so it cannot tell.

Tests: fixtures `env_missing` (`.gitignore` created) and `env_negated` (new last line beats `!.env`), a file in a sub-folder with a `.gitignore` that has no final newline, the nested `!` refusal, and corpus `app_01_ecommerce`.

### missing_role_check (copy only)
Like the login fix, with role decorators instead of login ones:
1. A role decorator **above** the route decorator (Flask ignores it) is moved below it.
2. Otherwise a role decorator the project already uses on other routes is added above the `def` line, chosen the same way as for login (same file first, then the most used, then by name; it must be defined or imported in this file, or an absolute import is copied). "Role decorator" means a login-style decorator whose name has `admin`, `role`, `permission`, `superuser` or `moderator`.
3. **No fix** when the project has none to copy (corpus `app_02_admin_cms`): which role may open the page, and how the app stores it, is the developer's decision. An inline check such as `if session["role"] != "admin": abort(403)` is not copied.

Tests: fixture `role_app` (four routes get `@admin_only`, the misplaced one is moved), corpus `app_02_admin_cms` (advice only).

### missing_ownership_check (advice only)
Always "No automatic fix", with the advice to add the owner to the query (`AND user_id = ?` with the logged-in user's id) or compare the owner and return 403. The right check depends on how the app stores the logged-in user and which column holds the owner.
