# The path traversal rule (`path_traversal`): how it works

This document explains the `path_traversal` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a value the visitor types is used to build a file path, so the visitor can pass `../../etc/passwd` to leave the intended folder and read or delete files they should not reach.

The exact rule is in `docs/03-detection-rules.md`, part 5 (the shared tracker is part 5a). The code is `engine/secureflow/path_traversal.py` and the shared `engine/secureflow/taint.py`. This document explains both.

---

## 1. Why this rule was needed

Download and upload pages are everywhere in real apps. The page may be behind a login, and the file may be in the right folder, but if the visitor chooses the name, `../` lets them walk out of that folder. Login and role rules cannot see this.

The rules before it ask *who* may open a page:

| Rule | The question it asks |
|---|---|
| Missing login (part 3) | Who are you? |
| Missing role check (part 9) | Are you an admin? |
| Missing ownership check (part 10) | Is this record yours? |
| **Path traversal (part 5, new)** | **What did the visitor type, and where does it end up?** |

This is the corpus app `app_03_idor`. Here is the unsafe route, then the safe twin next to it:

```python
@app.route('/download')
@login_required
def download():
    name = request.args.get('file', '')                  # the visitor chooses the file name
    return send_file(os.path.join("files", name))        # ../ in name escapes the folder
```

```python
@app.route('/download-safe')
@login_required
def download_safe():
    name = secure_filename(request.args.get('file', ''))   # cleaned
    return send_file(os.path.join("files", name))
```

SecureFlow flags `/download` and does not flag `/download-safe`.

## 2. The rule in one sentence

A route is flagged when a value the visitor chooses becomes (part of) a **file path** given to `open`, `send_file`, `send_from_directory`, `os.remove`, `os.unlink`, `os.rmdir` or `shutil.rmtree`, and it was not cleaned with `secure_filename`, `basename` or `safe_join` first.

The rule answers it in four small parts: **source**, **spread**, **sink**, **sanitizer**. All four rules of this kind share the first two parts (`taint.py`) and differ in the last two.

## 3. Part one: where the visitor's value comes in (the source)

A **source** is a place a visitor can put a value: `request.args` (the address), `request.form` (a form), `request.values`, `request.get_json()` / `request.json`, `request.files`, `request.headers`, `request.cookies`, and a **URL variable** that the handler takes as an argument (`/tools/<name>`).

`name` above is a source: it comes from `request.args`. A URL variable with the converter `int`, `float` or `uuid` is not a source, because Flask only lets digits or a UUID through. A URL variable the handler does not take as an argument is ignored.

## 4. Part two: how the value travels (spread)

The tracker reads the route handler **in code order**. Once a value is tainted, every variable assigned from it is tainted, and so is anything built from it:

```python
name = request.args.get('file', '')            # name is tainted
path = os.path.join("files", name)              # path is tainted (join passes the taint on)
send_file(path)                                 # the sink gets a tainted value
```

Building text with `+`, `%`, an f-string or `.format()` keeps the taint. So does `data.get("key")` or `data["key"]` of a tainted container; the key is then used to name the value in the explanation. If a variable is set again to a clean value directly in the function body, it is clean from that line on. Inside an `if`, `for` or `try` the tracker cannot know the line runs, so the variable stays tainted.

## 5. Part three: the risky place (the sink)

The **first argument** of `open(...)`, `io.open(...)`, `send_file(...)`, `os.remove(...)`, `os.unlink(...)`, `os.rmdir(...)` and `shutil.rmtree(...)`, and the **second argument** (the file name) of `send_from_directory(directory, filename)`. For `send_from_directory` the first argument is the folder chosen by the developer, so only the file name is checked.

The first sink that gets a tainted value ends the search. There is **one finding per route**, on the line of that call.

## 6. Part four: what makes the value safe (the sanitizers)

**Counts as cleaning:** `secure_filename(...)`, `os.path.basename(...)` / `basename(...)`, `safe_join(...)`, `int(...)` and `float(...)`. A call to one of these makes the whole expression clean.

**Does not count:** `.strip()`, `.lower()`, and `os.path.join(...)`. Joining a visitor value onto a folder name does **not** make it safe: `os.path.join("files", "../secret")` still leaves the folder. Only a real cleaning step makes a value safe.

## 7. The finding

| Field | Value |
|---|---|
| `problem_class` | `unsafe_input` |
| `problem_type` | `path_traversal` |
| `severity` | High (the visitor controls what runs) |
| `finding_status` | `unconfirmed` |
| `url_path`, `file_path` | the route and its file |
| `line_number` | the line of the risky call (the sink), **not** the route's line |
| `finding_match_key` | first 12 characters of a hash of `url_path`, the type and `file_path` |

The explanation is written in plain words and names where the value comes from. Example:

> This route (GET /download) uses a value the visitor chooses (file from the query string) in a file path on line N. A visitor can include `../` to escape the intended folder and read or remove other files. Clean the filename with `secure_filename()` or `os.path.basename()`, or join paths with `werkzeug.utils.safe_join()`. This was found by reading the code and has not been tested live.

## 8. Where this fits in one scan

1. The engine finds the Python files and reads each as a tree (`ast`). It never runs them.
2. It finds the routes and their login protections (parts 1 and 2).
3. The access rules run (parts 3, 9, 10).
4. This rule runs on **every** route, logged in or not. Then the other three unsafe input rules run.
5. The findings are sorted by file and line, and printed as JSON in the format of `docs/04-findings.schema.json`.

## 9. Honest limits (say these to the panel)

- Only the listed file functions are sinks. `pathlib.Path(...).read_text()`, `os.rename`, `shutil.copy`, `zipfile` and similar are not looked at.
- The rule does not check that a path stays inside a folder after a check such as `if ".." in name: abort(400)` or `os.path.realpath(...)`. A route with such a check is still flagged (when unsure, flag).
- Only the route handler itself is read. A helper function that opens the file is not followed.
- Cleaning with `secure_filename` or `basename` is trusted as soon as it is called on the value.
- Like every code-only result, the finding is Unconfirmed. FYP-2 confirms it live.

## 10. Results on the corpus

- `app_03_idor`: `/download` is flagged (`should_flag`), `/download-safe` is not (`should_not_flag`).
- The sample app `path_app` has 10 routes: 5 are flagged and 5 are not.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm. The false alarm is the older `/user/profile` in `app_02_admin_cms`, not this rule.
- The ground truth entry has no `http_methods`, because this finding sits on the sink line, not the route line (`CLAUDE.md`, decisions).

## 11. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/path_traversal.py` | The rule: the sink, the sanitizers and the finding text |
| `engine/secureflow/taint.py` | The shared tracker: sources, spread, sanitizers, one finding per route |
| `engine/main.py` | Runs the rule in every scan |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type, so the corpus score counts it |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` gives the type its group name in the results list |
| `docs/04-findings.schema.json` | The result format (the type and the class `unsafe_input`) |
| `engine/tests/fixtures/path_app/app.py` | The sample app, one route per case |
| `engine/tests/test_path_traversal.py`, `engine/tests/test_taint.py` | The tests |
| `corpus/app_03_idor/` | The corpus app with the real example |

## 12. What the tests prove (`test_path_traversal.py`, 7 tests, and `test_taint.py`, 9 tests)

- `test_exactly_the_unsafe_routes_are_flagged` and `test_safe_paths_are_not_flagged`: the 5 unsafe routes of `path_app` are flagged, the 5 safe ones (`secure_filename`, `basename`, `safe_join`, `int`, a fixed path) are not.
- `test_finding_fields_and_explanation` and `test_output_follows_the_schema`: the finding has the right fields and passes the schema.
- `test_send_from_directory_checks_second_argument`: for `send_from_directory` only the file name is the sink.
- `test_strip_does_not_clean_file_path`: string methods do not clean.
- `test_reassignment_with_basename_clears_taint`: a value set again from `basename(...)` is clean afterwards.
- `test_taint.py`: the shared tracker itself (sources, spread, sanitizers, URL variables) is tested apart from any rule.

## 13. Questions a panel might ask

**Why is `os.path.join` not a sanitizer?**  
It only glues text together. If the second part starts with `../` or `/`, the result leaves the folder.

**Why does `send_from_directory` use the second argument?**  
The first argument is the folder the developer chose. The file name, the second argument, is what the visitor controls.

**What does `secure_filename` do?**  
It removes directory parts and odd characters, so `../../x` becomes `x`.

**Why a delete function like `os.remove` too?**  
Path traversal is not only reading. A visitor value in `os.remove` can delete files.

**Does SecureFlow read the files?**  
No. It reads the Python code of the app, never the files the app serves.

**What does it miss?**  
`pathlib`, `shutil.copy` and similar calls, helper functions, and path checks written by the developer. These are listed in part 9.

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
