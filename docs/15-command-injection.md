# The command injection rule (`command_injection`): how it works

This document explains the `command_injection` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a value the visitor types is passed to a system shell command, so the visitor can add shell operators such as `; rm -rf /` or `&& whoami` and run commands of their own on the server.

The exact rule is in `docs/03-detection-rules.md`, part 5 (the shared tracker is part 5a). The code is `engine/secureflow/command_injection.py` and the shared `engine/secureflow/taint.py`. This document explains both.

---

## 1. Why this rule was needed

A page that runs a program for the visitor (ping, convert a picture, unzip a file) is a common place for a serious mistake: building the command as one string. The access rules cannot see this. `/ping` is behind a login and a normal user can still make the server run any command.

The rules before it ask *who* may open a page:

| Rule | The question it asks |
|---|---|
| Missing login (part 3) | Who are you? |
| Missing role check (part 9) | Are you an admin? |
| Missing ownership check (part 10) | Is this record yours? |
| **Command injection (part 5, new)** | **What did the visitor type, and where does it end up?** |

This is the corpus app `app_01_ecommerce`. Here is the unsafe route, then the safe twin next to it:

```python
@app.route('/ping')
@login_required
def ping():
    host = request.args.get('host', '')           # the visitor chooses host
    os.system("ping -c 1 " + host)                # the value goes into a shell command
    return "done"
```

```python
@app.route('/ping-safe')
@login_required
def ping_safe():
    host = request.args.get('host', '')
    subprocess.run(["ping", "-c", "1", host])     # a list, no shell
    return "done"
```

SecureFlow flags `/ping` and does not flag `/ping-safe`.

## 2. The rule in one sentence

A route is flagged when a value the visitor chooses becomes part of a command that is run **through a shell**: `os.system(...)`, `os.popen(...)`, or `subprocess.run/Popen/call/check_call/check_output(...)` with `shell=True`, and nothing cleaned it first.

The rule answers it in four small parts: **source**, **spread**, **sink**, **sanitizer**. All four rules of this kind share the first two parts (`taint.py`) and differ in the last two.

## 3. Part one: where the visitor's value comes in (the source)

A **source** is a place a visitor can put a value: `request.args` (the address), `request.form` (a form), `request.values`, `request.get_json()` / `request.json`, `request.files`, `request.headers`, `request.cookies`, and a **URL variable** that the handler takes as an argument (`/tools/<name>`).

`host` above is a source: it comes from `request.args`. A URL variable with the converter `int`, `float` or `uuid` is not a source, because Flask only lets digits or a UUID through. A URL variable the handler does not take as an argument is ignored.

## 4. Part two: how the value travels (spread)

The tracker reads the route handler **in code order**. Once a value is tainted, every variable assigned from it is tainted, and so is anything built from it:

```python
host = request.args.get('host', '')     # host is tainted
cmd = "ping -c 1 " + host                # cmd is tainted
os.system(cmd)                           # the sink gets a tainted value
```

Building text with `+`, `%`, an f-string or `.format()` keeps the taint. So does `data.get("key")` or `data["key"]` of a tainted container; the key is then used to name the value in the explanation. If a variable is set again to a clean value directly in the function body, it is clean from that line on. Inside an `if`, `for` or `try` the tracker cannot know the line runs, so the variable stays tainted.

## 5. Part three: the risky place (the sink)

The **first argument** of `os.system(...)` and `os.popen(...)` (they always use a shell), and of `subprocess.run`, `.Popen`, `.call`, `.check_call` and `.check_output` **only when `shell=True` is written**. A list of arguments without `shell=True` (`subprocess.run(["ping", "-c", "1", host])`) is never flagged: Python starts the program directly and the value stays one argument, so `; rm -rf /` is only text. `shell=False`, or `shell` set to something other than the constant `True`, is not flagged either.

The first sink that gets a tainted value ends the search. There is **one finding per route**, on the line of that call.

## 6. Part four: what makes the value safe (the sanitizers)

**Counts as cleaning:** `shlex.quote(...)`, `quote(...)`, `int(...)` and `float(...)`. A call to one of these makes the whole expression clean.

**Does not count:** `.strip()`, `.lower()` and other string methods. `host.strip()` still contains `; whoami`. Only a real cleaning step makes a value safe.

## 7. The finding

| Field | Value |
|---|---|
| `problem_class` | `unsafe_input` |
| `problem_type` | `command_injection` |
| `severity` | High (the visitor controls what runs) |
| `finding_status` | `unconfirmed` |
| `url_path`, `file_path` | the route and its file |
| `line_number` | the line of the risky call (the sink), **not** the route's line |
| `finding_match_key` | first 12 characters of a hash of `url_path`, the type and `file_path` |

The explanation is written in plain words and names where the value comes from. Example:

> This route (GET /ping) passes a value the visitor chooses (host from the query string) into a system shell command on line N. A visitor can add shell operators (such as `;` or `&&`) and run commands of their own on the server. Pass an argument list to `subprocess.run([...])` without `shell=True`, or clean the value with `shlex.quote()`. This was found by reading the code and has not been tested live.

## 8. Where this fits in one scan

1. The engine finds the Python files and reads each as a tree (`ast`). It never runs them.
2. It finds the routes and their login protections (parts 1 and 2).
3. The access rules run (parts 3, 9, 10).
4. This rule runs on **every** route, logged in or not. Then the other three unsafe input rules run.
5. The findings are sorted by file and line, and printed as JSON in the format of `docs/04-findings.schema.json`.

## 9. Honest limits (say these to the panel)

- Only `os.system`, `os.popen` and the five `subprocess` functions are sinks. Other ways to run a program (`os.exec*`, `os.spawn*`, `pty`, third-party libraries) are not looked at.
- `shell=True` must be written as the constant `True`. If `shell` is a variable, the call is not flagged (when we cannot see it, we do not guess).
- Only the route handler itself is read. A helper function that builds and runs the command is not followed.
- `shlex.quote(...)` and `int(...)` are trusted as soon as they are called on the value. A wrong use of them (quoting only part of the string) is not checked.
- Like every code-only result, the finding is Unconfirmed. FYP-2 confirms it live.

## 10. Results on the corpus

- `app_01_ecommerce`: `/ping` is flagged (`should_flag`), `/ping-safe` is not (`should_not_flag`).
- The sample app `cmdi_app` has 11 routes: 6 are flagged and 5 are not.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm. The false alarm is the older `/user/profile` in `app_02_admin_cms`, not this rule.
- The ground truth entry has no `http_methods`, because this finding sits on the sink line, not the route line (`CLAUDE.md`, decisions).

## 11. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/command_injection.py` | The rule: the sink, the sanitizers and the finding text |
| `engine/secureflow/taint.py` | The shared tracker: sources, spread, sanitizers, one finding per route |
| `engine/main.py` | Runs the rule in every scan |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type, so the corpus score counts it |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` gives the type its group name in the results list |
| `docs/04-findings.schema.json` | The result format (the type and the class `unsafe_input`) |
| `engine/tests/fixtures/cmdi_app/app.py` | The sample app, one route per case |
| `engine/tests/test_command_injection.py`, `engine/tests/test_taint.py` | The tests |
| `corpus/app_01_ecommerce/` | The corpus app with the real example |

## 12. What the tests prove (`test_command_injection.py`, 8 tests, and `test_taint.py`, 9 tests)

- `test_exactly_the_unsafe_routes_are_flagged` and `test_safe_commands_are_not_flagged`: the 6 unsafe routes of `cmdi_app` are flagged, the 5 safe ones (a list, `shell=False`, `shlex.quote`, `int`, a fixed command) are not.
- `test_finding_fields_and_explanation` and `test_output_follows_the_schema`: the finding has the right fields and passes the schema.
- `test_subprocess_call_and_check_call_with_shell_true`: every `subprocess` function with `shell=True` counts.
- `test_subprocess_with_shell_truthy_non_true_is_not_flagged`: only the constant `True` counts.
- `test_strip_does_not_clean_command_argument`: string methods do not clean.
- `test_reassignment_with_shlex_quote_clears_taint`: a value set again from `shlex.quote(...)` is clean afterwards.
- `test_taint.py`: the shared tracker itself (sources, spread, sanitizers, URL variables) is tested apart from any rule.

## 13. Questions a panel might ask

**Why is a list without `shell=True` safe?**  
Without a shell there is no `;` or `&&` to interpret. Python starts the program and gives it the value as one argument.

**Why is `os.system` always flagged when the value is tainted?**  
`os.system` always uses a shell, so a visitor value in its string can add commands.

**What does `shlex.quote` do?**  
It wraps the value so the shell sees it as one harmless word.

**Does SecureFlow run the command?**  
No. It reads the code only. Nothing in the scanned app is run.

**What if the command is built in another function?**  
It is not followed. This is listed as a limit.

**Why is `int()` a sanitizer here?**  
A number cannot contain a shell operator.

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
