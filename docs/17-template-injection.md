# The template injection rule (`template_injection`): how it works

This document explains the `template_injection` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a value the visitor types is built into the **source** of a template, so the visitor can type template code such as `{{ 7*7 }}` or `{{ config }}` and run code on the server.

The exact rule is in `docs/03-detection-rules.md`, part 5 (the shared tracker is part 5a). The code is `engine/secureflow/template_injection.py` and the shared `engine/secureflow/taint.py`. This document explains both.

---

## 1. Why this rule was needed

Flask uses the Jinja2 template language. A template is code: `{{ 7*7 }}` prints 49 and `{{ config }}` prints the app's settings. If the visitor's text is glued into the template, the visitor writes template code. The access rules cannot see this; `/greet` has a login check and is still dangerous.

The rules before it ask *who* may open a page:

| Rule | The question it asks |
|---|---|
| Missing login (part 3) | Who are you? |
| Missing role check (part 9) | Are you an admin? |
| Missing ownership check (part 10) | Is this record yours? |
| **Template injection (part 5, new)** | **What did the visitor type, and where does it end up?** |

This is the corpus app `app_02_admin_cms`. Here is the unsafe route, then the safe twin next to it:

```python
@app.route('/greet')
@login_required
def greet():
    name = request.args.get('name', '')                              # the visitor chooses name
    return render_template_string("<h3>Hello " + name + "</h3>")     # name becomes template code
```

```python
@app.route('/greet-safe')
@login_required
def greet_safe():
    name = request.args.get('name', '')
    return render_template_string("<h3>Hello {{ name }}</h3>", name=name)   # name is only data
```

SecureFlow flags `/greet` and does not flag `/greet-safe`.

## 2. The rule in one sentence

A route is flagged when a value the visitor chooses becomes part of the **template source** given to `render_template_string(...)`, `Template(...)` or `.from_string(...)`, and was not turned into a number first.

The rule answers it in four small parts: **source**, **spread**, **sink**, **sanitizer**. All four rules of this kind share the first two parts (`taint.py`) and differ in the last two.

## 3. Part one: where the visitor's value comes in (the source)

A **source** is a place a visitor can put a value: `request.args` (the address), `request.form` (a form), `request.values`, `request.get_json()` / `request.json`, `request.files`, `request.headers`, `request.cookies`, and a **URL variable** that the handler takes as an argument (`/tools/<name>`).

`name` above is a source: it comes from `request.args`. A URL variable with the converter `int`, `float` or `uuid` is not a source, because Flask only lets digits or a UUID through. A URL variable the handler does not take as an argument is ignored.

## 4. Part two: how the value travels (spread)

The tracker reads the route handler **in code order**. Once a value is tainted, every variable assigned from it is tainted, and so is anything built from it:

```python
name = request.args.get('name', '')      # name is tainted
page = "<h3>Hello " + name + "</h3>"      # page is tainted
render_template_string(page)              # the sink gets a tainted value
```

Building text with `+`, `%`, an f-string or `.format()` keeps the taint. So does `data.get("key")` or `data["key"]` of a tainted container; the key is then used to name the value in the explanation. If a variable is set again to a clean value directly in the function body, it is clean from that line on. Inside an `if`, `for` or `try` the tracker cannot know the line runs, so the variable stays tainted.

## 5. Part three: the risky place (the sink)

The **first argument** of `render_template_string(...)` (also `flask.render_template_string`), `Template(...)` / `jinja2.Template(...)`, and `.from_string(...)` on any object (for example a Jinja2 `Environment`). Only the first argument is template code. Keyword arguments (`name=name`) are passed to the template as **data**, so they are safe and are not looked at. `render_template("page.html", name=name)` is safe for the same reason: the template is a file the developer wrote.

The first sink that gets a tainted value ends the search. There is **one finding per route**, on the line of that call.

## 6. Part four: what makes the value safe (the sanitizers)

**Counts as cleaning:** `int(...)` and `float(...)`: a number cannot contain `{{ }}` or `{% %}`. A call to one of these makes the whole expression clean.

**Does not count:** `.strip()`, `.lower()` and other string methods. `{{ 7*7 }}` is the same in any case. Only a real cleaning step makes a value safe.

## 7. The finding

| Field | Value |
|---|---|
| `problem_class` | `unsafe_input` |
| `problem_type` | `template_injection` |
| `severity` | High (the visitor controls what runs) |
| `finding_status` | `unconfirmed` |
| `url_path`, `file_path` | the route and its file |
| `line_number` | the line of the risky call (the sink), **not** the route's line |
| `finding_match_key` | first 12 characters of a hash of `url_path`, the type and `file_path` |

The explanation is written in plain words and names where the value comes from. Example:

> This route (GET /greet) builds a template from a value the visitor chooses (name from the query string) on line N. A visitor can type template expressions such as `{{ 7*7 }}` and run code on the server. Render a template file with `render_template("page.html", name=value)` or pass the visitor value as a keyword variable instead of joining it into the template string. This was found by reading the code and has not been tested live.

## 8. Where this fits in one scan

1. The engine finds the Python files and reads each as a tree (`ast`). It never runs them.
2. It finds the routes and their login protections (parts 1 and 2).
3. The access rules run (parts 3, 9, 10).
4. This rule runs on **every** route, logged in or not. Then the other three unsafe input rules run.
5. The findings are sorted by file and line, and printed as JSON in the format of `docs/04-findings.schema.json`.

## 9. Honest limits (say these to the panel)

- Only `render_template_string`, `Template` and `.from_string` are sinks. Other template engines (Mako, Django templates, Chameleon) are not looked at.
- Escaping the value (for example `markupsafe.escape(...)`) is **not** treated as cleaning, because escaping HTML characters does not stop `{{ ... }}` from being read as template code. Such a route is still flagged.
- Only the route handler itself is read. A helper function that builds the template is not followed.
- A template file that the developer wrote but that itself contains `{{ ... | safe }}` is a different problem (cross-site scripting) and is not covered by this rule.
- Like every code-only result, the finding is Unconfirmed. FYP-2 confirms it live (for example by sending `{{ 7*7 }}` and looking for 49).

## 10. Results on the corpus

- `app_02_admin_cms`: `/greet` is flagged (`should_flag`), `/greet-safe` is not (`should_not_flag`).
- The sample app `ssti_app` has 8 routes: 4 are flagged and 4 are not.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm. The false alarm is the older `/user/profile` in `app_02_admin_cms`, not this rule.
- The ground truth entry has no `http_methods`, because this finding sits on the sink line, not the route line (`CLAUDE.md`, decisions).

## 11. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/template_injection.py` | The rule: the sink, the sanitizers and the finding text |
| `engine/secureflow/taint.py` | The shared tracker: sources, spread, sanitizers, one finding per route |
| `engine/main.py` | Runs the rule in every scan |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type, so the corpus score counts it |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` gives the type its group name in the results list |
| `docs/04-findings.schema.json` | The result format (the type and the class `unsafe_input`) |
| `engine/tests/fixtures/ssti_app/app.py` | The sample app, one route per case |
| `engine/tests/test_template_injection.py`, `engine/tests/test_taint.py` | The tests |
| `corpus/app_02_admin_cms/` | The corpus app with the real example |

## 12. What the tests prove (`test_template_injection.py`, 7 tests, and `test_taint.py`, 9 tests)

- `test_exactly_the_unsafe_routes_are_flagged` and `test_safe_templates_are_not_flagged`: the 4 unsafe routes of `ssti_app` are flagged, the 4 safe ones (a template file with the value as a context variable, a fixed template with a keyword variable, a fixed `jinja2.Template` with the value in `.render(...)`, a fixed template) are not. `int()` is checked by its own test below.
- `test_finding_fields_and_explanation` and `test_output_follows_the_schema`: the finding has the right fields and passes the schema.
- `test_qualified_jinja2_template_is_flagged`: `jinja2.Template(...)` counts like `Template(...)`.
- `test_int_sanitizes_template_value`: a number cannot be template code.
- `test_strip_does_not_clean_template_string`: string methods do not clean.
- `test_taint.py`: the shared tracker itself (sources, spread, sanitizers, URL variables) is tested apart from any rule.

## 13. Questions a panel might ask

**Why is `render_template_string("Hello {{ name }}", name=name)` safe?**  
The template text is fixed. `name` is given as data, and Jinja2 prints data without reading it as template code.

**Why is escaping not a sanitizer here?**  
Escaping protects the page from HTML tricks. The danger here is earlier: the value is read as template code before any output.

**What can an attacker do with `{{ config }}`?**  
Read the app's settings, which often hold the secret key and database password. From there some payloads reach Python itself.

**Does SecureFlow type `{{ 7*7 }}` into the app?**  
No. That is a live test, which belongs to FYP-2.

**What does it miss?**  
Other template engines, and templates built in helper functions.

**Why High?**  
The visitor can run code on the server.

## Words used here

| Word | Meaning |
|---|---|
| *Suspect* | A place in the code that looks unsafe but has not been tested. |
| *Unconfirmed* | The label every suspect gets for now. Only a live test (FYP-2) can confirm one. |
| *AST* | A tree of the code's parts, made by Python's `ast` module. It lets us read code without running it. |
| *Taint tracking* | Following a value from where the visitor typed it to where it is used. |
| *Source* | Where a visitor value comes in, such as `request.args`. |
| *Sink* | A risky place for a visitor value. |
| *Sanitizer* | Something that makes the value safe. |
