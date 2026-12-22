# Detection rules (midterm)

The engine reads Python files with the `ast` module. It never runs the scanned code. Skip folders: `venv`, `.venv`, `env`, `node_modules`, `__pycache__`, `.git`, `tests` of the scanned project is scanned normally. A file with a syntax error is skipped and listed in `files_skipped` with the reason.

## 1. Finding routes
A route is a function decorated with one of:
- `@app.route("/path", methods=[...])` where `app` is a `Flask(...)` object
- `@bp.route("/path", ...)` where `bp` is a `Blueprint(...)`. If the Blueprint is registered with `url_prefix` (in `Blueprint(..., url_prefix=...)` or `app.register_blueprint(bp, url_prefix=...)`), prepend it. If the prefix cannot be found, use the route path alone.
- `@app.get("/path")`, `@app.post(...)`, `.put`, `.delete`, `.patch` shortcuts
- `app.add_url_rule("/path", view_func=fn, methods=[...])`
- `@bp.route("/path")` on a `MethodView` class (the Flask-Smorest style). Each method of the class named `get`, `post`, `put`, `delete` or `patch` is its own route, with that one HTTP method; other methods (helpers) are not routes. Its line is the method's topmost decorator, or its `def` line. Its protections are the decorators on that method plus the class's `decorators = [...]` list, so `@jwt_required()` on `get` protects only GET. Decorators written on the class itself wrap the class, not the view, so they protect nothing and are not reported as misplaced. Rules that read the handler's name (privileged words, the public allowlist, admin-style routes) read the class name instead, because the method is only called `get` or `post`. (Added after scanning an outside Flask-Smorest course project, where these routes were not found at all.)
Record: `url_path`, `http_methods` (default `["GET"]`), `file_path`, `line_number` (line of the decorator), and the handler function node.

## 2. Detecting protections
A route is **protected** if any of the following is true. Record what was found in `protections_found`.

a. **Decorator.** A decorator on the handler whose name (the last part of a dotted name, case-insensitive) is one of: `login_required`, `jwt_required`, `fresh_jwt_required`, `token_required`, `auth_required`, `admin_required`, `roles_required`, `role_required`, `permission_required`, `requires_auth`, `verify_jwt_in_request`, `login_manager.login_required`. Also treat any decorator whose name contains `login`, `auth`, `admin`, `role`, `permission` or `jwt` as a protection (this guess is recorded as `custom_decorator:<name>`).

b. **Blueprint-wide hook.** If the route's Blueprint has a `@bp.before_request` function that contains a check (see d), all routes of that Blueprint are protected. Same for `@app.before_request`, unless it excludes specific endpoints (then only protect the others when this is easy to determine; otherwise mark the hook as `before_request_partial` and treat routes as protected).

c. **Class-based protection.** For `MethodView` classes, a `decorators = [login_required, ...]` list protects the class's routes.

d. **Inline checks** inside the handler body or a before_request body: any of
   - a reference to `current_user.is_authenticated` or `current_user.is_active`
   - an `if` that tests the session for a user key (`session.get("user_id")`, `session["user"]`, `"user_id" in session`; key name containing `user`, `uid`, `login`, `auth` or `token`) and, in either branch, turns the visitor away: a `return redirect(...)`, an `abort(...)`, a `raise`, or an error answer such as `return "...", 401` (or 403). Only reading the user from the session, as in `user_id = session.get("user_id", 1)`, is not a check, because it does not stop anyone. (Tightened in Step 6, after the corpus showed two such misses; see `docs/results-midterm.md`.)
   - a call to `abort(401)` or `abort(403)`
   - a `redirect` to a URL whose text contains `login` inside an `if` that tests the session or current_user
   - `get_jwt_identity()` or `verify_jwt_in_request()`
   - `request.headers.get("Authorization")` tested in an `if`

If none apply, the route is **unprotected**.

**Decorator order matters.** Python applies decorators from the bottom up, and `@app.route` saves the view at the moment it runs. So only decorators *below* `@app.route` (or `@bp.route`, `@app.get`, ...) protect the route. A `@login_required` written *above* the route decorator wraps the function after Flask has already saved it, so Flask ignores it and the route is unprotected. The engine keeps such misplaced protection decorators so the finding can say so (see part 3). For `add_url_rule(..., view_func=fn)` every decorator on `fn` counts, because Flask receives the function after all of them were applied.

## 3. The rule: missing login (`missing_login`)
Flag every unprotected route except the **public allowlist**. A route is public if its path (lowercased, trailing slash removed) is one of: `/`, `/index`, `/home`, `/login`, `/signin`, `/logout`, `/register`, `/signup`, `/forgot-password`, `/reset-password`, `/health`, `/healthz`, `/ping`, `/about`, `/contact`, `/static/...`, `/favicon.ico`; or the handler function name is one of `index`, `home`, `login`, `logout`, `register`, `signup`, `health`, `static`. Keep the list in one constants file so it is easy to change.

**Severity:** High if the route accepts POST, PUT, PATCH or DELETE, or one of the signals in part 7 applies (a privileged word in the path or handler name, or protected neighbours); otherwise Medium. (Before part 7, only `admin` in the path raised severity; `admin` is one of the privileged words.)

**Finding fields:** see `docs/04-findings.schema.json`.
- `problem_class`: `access_control`, `problem_type`: `missing_login`
- `finding_status`: `unconfirmed`
- `finding_match_key`: the first 12 hex characters of SHA-1 of `"<url_path>|<problem_type>|<file_path>"`
- `explanation`, plain language, filled from this template:
  `This route (<METHODS> <url_path>) has no login check that SecureFlow could find. Anyone who visits it may be able to use it without logging in. This was found by reading the code and has not been tested live.`

  `<METHODS>` is the route's methods joined with `, ` (for example `GET, POST`).
  If a signal from part 7 applies, its sentence is added before the last sentence.
  If a protection decorator sits above the route decorator (see part 2), one sentence is added after the first one: `A @login_required sits above the route decorator, so Flask ignores it; move it below.` The decorator is named as written in the code. With more than one: `@login_required, @roles_required('admin') sit above the route decorator, so Flask ignores them; move them below.`

**Misplaced decorator on a public route.** A route with a protection decorator above its route decorator is flagged even when it is on the public allowlist, because the decorator shows the developer wanted a login check there. Rewriting the code automatically is a fix suggestion and stays post-midterm.

## 4. Honest limits (state these in the UI and the demo)
- **Database-backed public pages are flagged.** A route that reads the database is never treated as public content (part 6), even if it only reads a shared table such as a product list. The code stage cannot tell whether a table is owned by users, so such pages stay flagged (Unconfirmed). The live stage (FYP-2) resolves them by checking what the response contains and whether the tables are user-owned (`docs/08-verification-design.md`). In the corpus these routes are listed under `known_limitations`.
- The tool guesses from the code. It can flag a route that is protected in a way it cannot see (for example a protection added by a library at the web server level).
- It cannot yet tell whether a route *should* be public, beyond the allowlist and the strict public content rule (part 6).
- This is why every result is Unconfirmed in FYP-1.

## 5. The unsafe input rules (`sql_injection`, `command_injection`, `path_traversal`, `template_injection`)
These four rules ask one question: does a value the visitor chooses reach a risky place without being cleaned first? They share one tracker (`engine/secureflow/taint.py`, part 5a) and differ only in the risky place (the **sink**) and in what counts as cleaning (the **sanitizers**). Each finding is `problem_class: "unsafe_input"`, severity High (the visitor controls what runs), status `unconfirmed`. The finding sits on the line of the risky call, not on the route's line. Step-by-step walkthroughs: `docs/14-sql-injection.md`, `docs/15-command-injection.md`, `docs/16-path-traversal.md`, `docs/17-template-injection.md`.

### 5a. Shared taint tracking (`taint.py`)
The tracker reads **one route handler at a time**, in code order. It never runs the code.

1. **Source** (a value the visitor chooses): `request.args`, `request.form`, `request.values`, `request.get_json()` / `request.json`, `request.files`, `request.headers`, `request.cookies`, and a URL variable that the handler takes as an argument (`/store/<name>`). A URL variable with the converter `int`, `float` or `uuid` is not a source, because Flask only lets digits or a UUID through.
2. **Spread.** A variable assigned from a tainted value (`=`, an annotated assignment, `+=`) is tainted. Anything built from a tainted part stays tainted: `+`, `%`, f-strings, `.format()`, lists, `os.path.join(...)`, and string methods such as `.strip()` or `.lower()`, which do **not** clean a value. `data.get("k")` and `data["k"]` of a tainted container are tainted, and the key names the value in the explanation.
3. **Set again.** A variable set again to a clean value directly in the function body is clean from that line on. Inside an `if`, `for` or `try` the tracker cannot be sure the line runs, so the variable stays tainted.
4. **Sanitizer.** A call to one of the rule's sanitizer functions makes the whole expression clean. Each rule has its own short list.
5. **Sink.** The call the rule watches. Only the argument that matters is looked at (for SQL, the query text, not the parameters). The first sink that gets a tainted argument ends the search: **one finding per route**.

Limits that apply to all four rules: only the route handler itself is read, so a value passed to a helper function that reaches the sink there is not followed; values that come from the database, from `session` or from a global are not sources; only calls written in the ways listed below are sinks.

### 5b. SQL injection (`sql_injection`)
- **Sink:** the first argument (the SQL text) of `.execute(...)` or `.executemany(...)`.
- **Sanitizers:** `int(...)` and `float(...)` (they turn the value into a number).
- **Not flagged:** a visitor value that is only in the parameters (`execute("... WHERE n = ?", (n,))`), and a value cleaned with `int()`.
- **Not looked at:** `text(...)` and ORM queries (SQLAlchemy), `executescript(...)`. An earlier version of this part named `text(...)` as a sink; the code never did, so it is a known limit.

### 5c. Command injection (`command_injection`)
- **Sink:** the first argument of `os.system(...)` and `os.popen(...)` (they always use a shell), and of `subprocess.run`, `.Popen`, `.call`, `.check_call`, `.check_output` **only when `shell=True` is written**.
- **Sanitizers:** `shlex.quote(...)`, `quote(...)`, `int(...)`, `float(...)`.
- **Not flagged:** a list without `shell=True` (`subprocess.run(["ping", "-c", "1", host])`), `shell=False`, or `shell` set to anything other than the constant `True`.

### 5d. Path traversal (`path_traversal`)
- **Sink:** the first argument of `open(...)`, `io.open(...)`, `send_file(...)`, `os.remove(...)`, `os.unlink(...)`, `os.rmdir(...)` and `shutil.rmtree(...)`, and the second argument (the filename) of `send_from_directory(...)`.
- **Sanitizers:** `secure_filename(...)`, `os.path.basename(...)` / `basename(...)`, `safe_join(...)`, `int(...)`, `float(...)`.
- **Not flagged:** a value cleaned with one of these before it is joined into the path. `os.path.join(...)` is not a sanitizer: it passes the taint on.

### 5e. Template injection (`template_injection`)
- **Sink:** the first argument (the template **source**) of `render_template_string(...)`, `Template(...)` / `jinja2.Template(...)`, and `.from_string(...)`.
- **Sanitizers:** `int(...)` and `float(...)` (a number cannot contain `{{ }}` or `{% %}`).
- **Not flagged:** the visitor value passed as a keyword variable (`render_template_string("Hello {{ name }}", name=name)`) or a template file (`render_template("page.html", name=name)`): Jinja2 treats those as data.

All four are code-only, so every finding is `unconfirmed`. FYP-2 confirms them live.

## 6. Public content (`public_content:static_response`)
Some routes have no login check because they need none: they give the same harmless text to everyone. This rule recognises them by what the handler **does**, not by the route's name, so it works for apps with hundreds of routes. It is strict on purpose: a page that is the same for everyone is not proof that it is public (an open admin page is also the same for everyone), so when unsure, the route is still flagged.

It is applied only to routes the missing-login rule would flag (unprotected and not on the public allowlist). A route is **public content** only when **all** of these are true:

1. It answers only `GET`, `HEAD` or `OPTIONS`.
2. Its path has no URL variables (no `<...>`).
3. Its only decorators are route decorators (`@app.route`, `@bp.get`, ...). Any other decorator might change what the route does.
4. The handler is a plain function with no arguments, and its body is one `return` (a docstring before it is allowed). Anything more (a variable, an `if`, a loop) is not trusted.
5. It does not mention `request`, `session`, `g`, `current_user`, `.cookies` or `.headers`.
6. It does not mention the database, files, programs or the network (`db`, `cursor`, `connection`, `os`, `subprocess`, `open`, `.execute`, `.executemany`, `.query`, `.commit`, ...), and calls nothing except `render_template`, `jsonify`, `url_for` and `make_response`, all with constant arguments. A call to any other function, including the project's own, means "not public content".
7. It returns a constant: a string or bytes, an f-string without placeholders (`f"Open 9 to 5"`), `jsonify({...})` of a dict of constants, `render_template("x.html")` with no keyword arguments or only constant ones, or `make_response(...)` around one of these.
8. For a template: the file is found in a `templates` folder (next to the route's file, next to the file that creates its app or Blueprint, or at the project root). It must contain no `{{ }}` expression and no `{% %}` statement other than `extends`, `block`, `endblock` and `include`. Templates it extends or includes are checked the same way. A missing file means "not public content".
9. The returned text and the template text contain none of: `password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `private`, `admin`, `credential` (any case).
10. Neither the path nor the handler name contains a privileged word: `admin`, `export`, `download`, `dump`, `backup`, `delete`, `remove`, `debug`, `config`, `internal`, `manage`, `users`.

A route that passes is not flagged. It is still listed under `routes`, with `protections_found: ["public_content:static_response"]`, so the developer can see the decision. All word lists are in `engine/secureflow/constants.py`.

**A route that reads the database is never public content**, even if it only reads a shared table such as a product list. See part 4.

## 7. Signals that raise severity
These never add or remove a finding. They only make a flagged route High and add one plain sentence to its explanation, so the developer looks at it first. Thresholds and word lists are in `engine/secureflow/constants.py`.

**a. Privileged words.** If the route's path or handler name contains (any case) `admin`, `export`, `download`, `dump`, `backup`, `delete`, `remove`, `debug`, `config`, `internal`, `manage` or `users`, the finding is High and gets: `The name suggests this route handles sensitive data or actions.` The same words also stop a route from being public content (part 6).

**b. Neighbour consistency.** Routes are grouped by their Blueprint, or, for routes on the app itself, by the first part of the path (`/help/search` is in group `help`). Only routes that need a login decision are counted: routes on the public allowlist and public content routes are left out. If a group has **at least 3** counted routes and **at least 60%** of them are protected, each unprotected route in the group is High and gets: `N of M other routes in the same group are protected, so this one may have been missed.` (M is the number of other counted routes in the group, N how many of them are protected.)

**c. Path syntax.** Paths are kept as Flask writes them, for example `/<int:id>/export`. Such a route is flagged like any other: Medium for GET, High if a signal applies (here, `export`).

All findings stay `unconfirmed`.

## 8. Routes the developer marks as public (`developer_marked:...`)
Some routes are public on purpose but the rules above cannot see it, for example a product list that reads the database (part 4). The developer can mark such a route as public in one of two ways. This applies only to routes the missing-login rule would flag. It is the developer's own claim, not something the engine checked.

a. **Comment.** A comment line `# secureflow: public` (any case, spaces allowed) directly above a route's decorators. Only the comment lines right above the topmost decorator count; a blank line or code in between breaks the link. For `add_url_rule(...)` the comment goes directly above that call. One comment above a function marks every route decorator on that function. Label: `developer_marked:comment`.

b. **Decisions file.** `<project>/.secureflow/route_decisions.json`:
```json
{ "public_routes": ["/catalog", "/public/*"] }
```
Each entry is a path written as Flask writes it, starting with `/`. A part written as `*` matches any one part of the path (anything without a `/`), so `/public/*` matches `/public/info` and `/public/<int:id>`, but not `/public/a/b`. A trailing slash is ignored. Matching is case-sensitive, as in Flask. Label: `developer_marked:decisions_file`.

If the file is not valid JSON, or `public_routes` is not a list of paths starting with `/`, the whole file is ignored, the scan goes on, and the file is listed in `files_skipped` with the reason.

The VS Code extension can write the comment for the developer: "Mark this route as public" on the lightbulb of a flagged route or in the results view (`docs/06-extension-ux.md`). This avoids typing mistakes: a misspelled comment such as `# securflow: public` is not a mark.

**What a mark does.** The route is not flagged. It is still listed in `routes`, with its label in `protections_found`, so the decision can always be seen. A marked route is not counted as a protected neighbour (part 7b), because nothing protects it.

**What a mark does not do.**
- A route with a protection decorator above its route decorator (part 2) is still flagged, even when marked: the misplaced decorator shows the developer wanted a login check, which contradicts the mark.
- A mark only answers the missing-login question. It never hides other kinds of findings (role checks, ownership checks).

A plain walkthrough of this part, the engine code and the extension action is in `docs/09-marking-routes-public.md`.

**Warning (show in the docs and the demo).** A wrong mark hides a real problem. Mark a route only when it is meant for everyone, and review the marks when the route changes.

## 9. The rule: missing role check (`missing_role_check`)
A page for admins needs two checks: "is the visitor logged in?" and "is the visitor an admin?". Part 3 covers the first. This rule flags routes that have the login check but where no role check could be found, so any logged-in user may be able to use them.

A route is flagged when **all** of these are true:
1. It is **login-protected**: `protections_found` holds a real protection (part 2), not only a "public on purpose" label (`public_content:...`, `developer_marked:...`). Routes with no protection are left to the missing-login rule, so one route never gets both findings.
2. It is **admin-style**: its path, its handler name, or the variable name of its Blueprint contains (any case) `admin`, `superuser` or `moderator`.
3. **No role check** is found. A role check is any of:
   - a decorator below the route decorator (or in a MethodView `decorators` list) named `admin_required`, `roles_required`, `role_required` or `permission_required`, or a home-made decorator whose name contains `role`, `admin`, `superuser`, `staff`, `permission` or `privilege`;
   - an `if` in the handler whose test mentions one of those words (a name such as `role`, an attribute such as `current_user.is_admin` or `has_role`, or a text such as `"admin"`) and whose branch turns the visitor away, as in part 2d (a redirect, `abort(...)`, `raise`, or `return ..., 401/403`);
   - the same kind of `if` in a `before_request` hook of the route's Blueprint, or of the app (an app hook covers every route).

   Just reading the role, as in `role = session.get("role")`, is not a check, because it stops no one.

**Severity:** always High (an admin page open to every logged-in user).

**Explanation template:** `This route (<METHODS> <url_path>) checks that the visitor is logged in, but SecureFlow found no admin or role check. Its name suggests it is meant for admins, so any logged-in user may be able to use it. This was found by reading the code and has not been tested live.` If a role-style decorator sits above the route decorator (part 2), the misplaced-decorator sentence from part 3 is added after the first sentence.

A plain walkthrough of this part is in `docs/10-missing-role-check.md`.

**Honest limits.** The rule trusts names: a decorator called `@admin_check` that checks nothing hides the problem, and an admin page whose name does not say "admin" is not looked at. A role check inside a helper function that the handler calls is not seen, so such a route is flagged (when unsure, flag). Like every code-only result, these findings are Unconfirmed; FYP-2 confirms them by calling the route as an ordinary test user.

## 10. The rule: missing ownership check (`missing_ownership_check`, also called IDOR)
IDOR means "Insecure Direct Object Reference": the visitor chooses which record to open (for example `/user/profile?id=2`), and the app opens it without checking that the record belongs to the visitor. A logged-in User A can then read or change User B's data by changing the number. Login and role checks do not help here, because User A is logged in and has the right role.

A route is flagged when **all** of these are true:
1. It is **login-protected**, as in part 9 (a real protection, not only a "public on purpose" label). Routes with no protection are left to the missing-login rule.
2. Its handler runs a query, `.execute(...)` or `.executemany(...)`, that starts with `SELECT`, `UPDATE` or `DELETE` (an `INSERT` adds a new row, it does not open someone else's). A query kept in a variable (`sql = "..."`) is followed in the same handler.
3. The query reads or changes a **user-owned table**: a table named after FROM, JOIN or UPDATE whose CREATE TABLE statement, found in a string in any Python file of the project or in a `.sql` file, shows that its rows belong to users:
   - the table is the users table itself (`user`, `users`, `account`, `accounts`), or
   - it has an owner column (`user_id`, `owner_id`, `author_id`, `account_id`, `customer_id`, `created_by`), or
   - one of its columns points to the users table (`REFERENCES users(id)`, also in a `FOREIGN KEY (...) REFERENCES users(...)` line).

   A table without a CREATE TABLE in the project is not looked at, because SecureFlow cannot tell who owns its rows. This is the "database tables the route reads" part of the rule, and the same idea as the private values in `docs/08-verification-design.md`, layer 4.
4. A value the **visitor chooses** goes into the query, as a parameter or inside the SQL text: a URL variable (`<int:note_id>`), or a value from `request.args`, `request.form`, `request.values`, `request.json` or `request.get_json()`, directly or through a local variable set from one of these. One such assignment is enough: in `user_id = request.args.get("id")`, followed by `if not user_id: user_id = session["user_id"]`, the visitor can still choose the id.
5. **No ownership check** is found. An ownership check is any of:
   - the query itself is tied to the logged-in user: one of its values is `session["user_id"]` or `session.get(...)` with a user key (as in part 2d), `current_user.id` (any `current_user` attribute except `is_authenticated`, `is_active`, `is_anonymous`), `g.user`, `get_jwt_identity()`, or a variable set only from these. For example `WHERE id = ? AND user_id = ?` with `(note_id, session["user_id"])`;
   - an `if` in the handler that compares (`==`, `!=`, `is`, `is not`) the logged-in user with something that is not a fixed value, and whose branch turns the visitor away, as in part 2d. For example `if note["user_id"] != session["user_id"]: abort(403)`. Comparing the session with a fixed value, as in `if session.get("user_id") is None`, is a login check, not an ownership check;
   - a decorator below the route decorator whose name contains `owner`, for example `@owner_required`.

**Severity:** always High (another user's private data, or a change to it).

**Explanation template:** `This route (<METHODS> <url_path>) checks that the visitor is logged in, but it reads a record from the <table> table using a value the visitor chooses (<value>). <why the table is user-owned>, and SecureFlow found no check that the record belongs to the visitor. A logged-in user may be able to see another user's data by changing that value. This was found by reading the code and has not been tested live.`
- `<value>` names the value, for example `id from the query string`, `note_id in the URL path`, `id from the form`, `id from the JSON body`. When several visitor values go into the query, one whose name contains `id` is named.
- `<why the table is user-owned>` is one of `Each row of that table is one user's data` (the users table), `In that table the user_id column says which user owns each row`, or `In that table the owner column points to the users table, so each row belongs to a user`.
- For `UPDATE` and `DELETE`: `changes a record in` and `change or delete another user's data`.

One route gets at most one ownership finding, for the first such query. It can also get a role check finding (part 9); they are different problems.

A plain walkthrough of this part is in `docs/11-missing-ownership-check.md`.

**Honest limits.**
- Only raw SQL through `.execute(...)` is read. ORM queries such as SQLAlchemy's `Note.query.get(note_id)` or `db.session.get(Note, id)` are not looked at yet, so such IDORs are missed.
- Tables created outside the project's code (migrations run elsewhere, an existing database) are unknown, so their routes are not flagged.
- An ownership check inside a helper function, or written as a call such as `if not current_user.owns(note): abort(403)`, is not seen, so the route is flagged (when unsure, flag). An `@owner_...` decorator that checks nothing hides the problem.
- The users table is always treated as private. A page meant to show other users' public profiles (`/user/<name>`) is flagged; the developer decides.
- Like every code-only result, these findings are Unconfirmed. FYP-2 confirms them by logging in as User A and asking for User B's record (`docs/08-verification-design.md`).

## 11. Exposed secrets (`hardcoded_secret`, `env_file_not_ignored`)
A secret is a password, key or token. Anyone who can read the code, including everyone who can see the repository on GitHub, can read a secret that is written there. These two rules use a new problem class, `exposed_secret`. Their findings belong to **no route**: `url_path` is the empty string `""`. They use the `files` and the project folder, not the routes.

**The value is never put in the result.** A finding names the setting and the line, never what is written there. This is tested.

### 11a. A secret written in the code (`hardcoded_secret`)
Looked at: an assignment of a **plain string** to
- a name (`API_KEY = "..."`), also inside a class (`class Config: SECRET_KEY = "..."`),
- `app.secret_key` (an attribute called `secret_key` on any object), or an attribute of a name such as `app`, `config` or `settings` (`config.API_KEY = "..."`),
- `app.config["SECRET_KEY"]` or `os.environ["X"]`,
- a keyword of `app.config.update(...)` or `app.config.from_mapping(...)`.

**Flag** when:
1. the **name says it is a secret**: it has the word `secret`, `password`, `passwd`, `passphrase` or `token`, or `key` together with `api`, `private`, `access`, `auth`, `encryption`, `signing`, `master` or `jwt` (`API_KEY`, `dbPassword`, `JWT_SECRET_KEY`); `key` alone is **not** enough (`CACHE_KEY`); a name that ends like a label or a setting (`_url`, `_field`, `_name`, `_header`, `_env`, `_ttl`, ...) is not a secret; **and**
2. the value is a real-looking string: not empty, no spaces (a message is not a secret) and not an obvious placeholder (`changeme`, `dev`, `your-secret-key`, `<...>`, `${...}`, `xxxx`).

**Also flag** a value that looks like an AWS access key id (`AKIA` followed by 16 capital letters or digits), whatever the name is.

**Not flagged:** a value read from the environment (`os.environ[...]`, `os.environ.get(...)`, `os.getenv(...)`) and a value that is not a plain string (an f-string, a `+`, a call, a number).

**Decision: `os.getenv("SECRET_KEY", "dev")` is not flagged.** The real value comes from the environment and `"dev"` is a placeholder. This is a known limit: if the default were a real secret it would be missed.

Finding: High, `url_path` `""`, `line_number` of the assignment. The explanation names the setting (`app.secret_key`), says anyone who can read the code can read it, and says to read it from the environment instead. Walkthrough: `docs/18-hardcoded-secret.md`.

### 11b. A `.env` file that git does not ignore (`env_file_not_ignored`)
A `.env` file usually holds passwords and keys. If `.gitignore` does not cover it, it can end up on GitHub.

1. **Find** every file named `.env` or `.env.<something>` (`.env.production`, `.env.local`). `.env.example`, `.sample`, `.template`, `.dist` and `.default(s)` are meant to be committed and are skipped. A **folder** named `.env` (a virtual environment) is not a file. The folders skipped by the other rules are skipped here too.
2. **Ask `.gitignore` the way git does.** Every `.gitignore` from the project folder down to the folder of the `.env` file is read. The **last** line that matches wins. A line that starts with `!` takes a file back out of the ignored list, so `.env*` followed by `!.env` does **not** ignore `.env`. Patterns follow git: `*` and `?` never match `/`, `**` may, a leading `/` or a `/` in the middle anchors the pattern to the folder of that `.gitignore`, a trailing `/` matches folders only, and a file inside an ignored folder is ignored. The matcher was checked against real `git check-ignore` on 1,120 cases with no difference.
3. **Flag** the file when git would not ignore it. The explanation says which of three things is true: there is no `.gitignore` at all, no line matches, or a `!` line (shown with its line number) puts it back.

Severity: **High** when the file holds a value that looks like a real secret (the same test as 11a), **Medium** otherwise. This is the only use of what is inside the file; the values are read and dropped. `file_path` is the `.env` file, `line_number` is 1 (the whole file is the problem). Walkthrough: `docs/19-env-file-not-ignored.md`.

### 11c. Honest limits of the secrets rules
- Only Python assignments are read. A secret in a `.yaml`, `.json`, `.js` or `.ini` file, inside an SQL string, in a dictionary literal or built with `+` or an f-string is not found.
- Only the AWS key shape is recognised by value. A token with another shape (for example a Stripe or GitHub token) in a variable with a harmless name is missed.
- `.gitignore` files **above** the scanned folder, `.git/info/exclude` and the global ignore file are not read. Whether the `.env` file was already committed is unknown (the explanation reminds the developer that ignoring it later does not remove it from git history).
- A secret that was already pushed is not detected as such; the explanation tells the developer to treat it as leaked and change it.
- Like every code-only result, these findings are Unconfirmed.

## 12. Not covered here
Live confirmation of any finding (FYP-2, `docs/08-verification-design.md`), ORM queries, secrets outside Python files, and taint that crosses function boundaries.
