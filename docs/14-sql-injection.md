# The sql injection rule (`sql_injection`): how it works

This document explains the `sql_injection` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a value the visitor types ends up inside the text of an SQL query, so the visitor can add SQL of their own, for example `' OR '1'='1`, and read or change data they should not reach.

The exact rule is in `docs/03-detection-rules.md`, part 5 (the shared tracker is part 5a). The code is `engine/secureflow/sql_injection.py` and the shared `engine/secureflow/taint.py`. This document explains both.

---

## 1. Why this rule was needed

SecureFlow's access rules ask who may open a page. They cannot see a page that everyone who may open it can still use to attack the database. In `/search` the login check is fine and the role check is fine, yet one visitor can type SQL into the search box. This is a different question: not *who*, but *what the visitor typed*.

The rules before it ask *who* may open a page:

| Rule | The question it asks |
|---|---|
| Missing login (part 3) | Who are you? |
| Missing role check (part 9) | Are you an admin? |
| Missing ownership check (part 10) | Is this record yours? |
| **SQL injection (part 5, new)** | **What did the visitor type, and where does it end up?** |

This is the corpus app `app_04_blog`. Here is the unsafe route, then the safe twin next to it:

```python
@app.route('/search')
@login_required
def search():
    q = request.args.get('q', '')                 # the visitor chooses q
    db = get_db()
    rows = db.execute("SELECT * FROM posts WHERE title = '" + q + "'").fetchall()
    return str(len(rows))
```

```python
@app.route('/search-safe')
@login_required
def search_safe():
    q = request.args.get('q', '')
    db = get_db()
    rows = db.execute("SELECT * FROM posts WHERE title = ? AND author_id = ?",
                      (q, session['user_id'])).fetchall()
    return str(len(rows))
```

SecureFlow flags `/search` and does not flag `/search-safe`.

## 2. The rule in one sentence

A route is flagged when a value the visitor chooses (`request.args`, `request.form`, ... or a URL variable) becomes part of the **text** of an SQL query passed to `.execute(...)` or `.executemany(...)`, and nothing turned it into a number first.

The rule answers it in four small parts: **source**, **spread**, **sink**, **sanitizer**. All four rules of this kind share the first two parts (`taint.py`) and differ in the last two.

## 3. Part one: where the visitor's value comes in (the source)

A **source** is a place a visitor can put a value: `request.args` (the address), `request.form` (a form), `request.values`, `request.get_json()` / `request.json`, `request.files`, `request.headers`, `request.cookies`, and a **URL variable** that the handler takes as an argument (`/tools/<name>`).

`q` above is a source: it comes from `request.args`, the query string of the address. A URL variable with the converter `int`, `float` or `uuid` is not a source, because Flask only lets digits or a UUID through. A URL variable the handler does not take as an argument is ignored.

## 4. Part two: how the value travels (spread)

The tracker reads the route handler **in code order**. Once a value is tainted, every variable assigned from it is tainted, and so is anything built from it:

```python
q = request.args.get('q', '')           # q is tainted
sql = "SELECT * FROM posts WHERE title = '" + q + "'"    # sql is tainted too
db.execute(sql)                           # the sink gets a tainted value
```

Building text with `+`, `%`, an f-string or `.format()` keeps the taint. So does `data.get("key")` or `data["key"]` of a tainted container; the key is then used to name the value in the explanation. If a variable is set again to a clean value directly in the function body, it is clean from that line on. Inside an `if`, `for` or `try` the tracker cannot know the line runs, so the variable stays tainted.

## 5. Part three: the risky place (the sink)

The **first argument** of `.execute(...)` or `.executemany(...)`: that is the SQL text. The parameters after it (`(q, session['user_id'])`) are sent to the database separately, so they can never change the SQL and are **not** looked at. That is why `/search-safe` is not flagged.

The first sink that gets a tainted value ends the search. There is **one finding per route**, on the line of that call.

## 6. Part four: what makes the value safe (the sanitizers)

**Counts as cleaning:** `int(...)` and `float(...)`: a number cannot contain SQL. A call to one of these makes the whole expression clean.

**Does not count:** `.strip()`, `.lower()`, `.replace("'", "")` and every other string method. Text with `' OR '1'='1` is still dangerous after `.lower()`. Only a real cleaning step makes a value safe.

## 7. The finding

| Field | Value |
|---|---|
| `problem_class` | `unsafe_input` |
| `problem_type` | `sql_injection` |
| `severity` | High (the visitor controls what runs) |
| `finding_status` | `unconfirmed` |
| `url_path`, `file_path` | the route and its file |
| `line_number` | the line of the risky call (the sink), **not** the route's line |
| `finding_match_key` | first 12 characters of a hash of `url_path`, the type and `file_path` |

The explanation is written in plain words and names where the value comes from. Example:

> This route (GET /search) puts a value the visitor chooses (q from the query string) into the text of an SQL query on line N. A visitor can type SQL of their own and read or change data they should not reach. Pass the value separately (for example `execute("... WHERE name = ?", (name,))`) or convert it with int() when it must be a number. This was found by reading the code and has not been tested live.

## 8. Where this fits in one scan

1. The engine finds the Python files and reads each as a tree (`ast`). It never runs them.
2. It finds the routes and their login protections (parts 1 and 2).
3. The access rules run (parts 3, 9, 10).
4. This rule runs on **every** route, logged in or not. Then the other three unsafe input rules run.
5. The findings are sorted by file and line, and printed as JSON in the format of `docs/04-findings.schema.json`.

## 9. Honest limits (say these to the panel)

- Only raw SQL through `.execute(...)` and `.executemany(...)` is read. `executescript(...)`, SQLAlchemy `text(...)` and ORM queries are not looked at, so injection there is missed. (An older version of `docs/03` named `text(...)` as a sink; the code never did.)
- Only the route handler itself is read. If the handler passes the value to a helper function and the helper builds the SQL, the rule does not follow it.
- A value that comes from the database, from `session` or from a global is not a source, even if it once came from a visitor (stored injection).
- `int(...)` is trusted only for the line it is on and for what is built from it. A cleaning step inside an `if` is not trusted, because the tracker cannot know the `if` runs.
- Like every code-only result, the finding is Unconfirmed. FYP-2 confirms it by sending a real payload to a disposable copy of the app.

## 10. Results on the corpus

- `app_04_blog`: `/search` is flagged (`should_flag`), `/search-safe` is not (`should_not_flag`).
- The sample app `sqli_app` has 17 routes: 11 are flagged and 6 are not.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm. The false alarm is the older `/user/profile` in `app_02_admin_cms`, not this rule.
- The ground truth entry has no `http_methods`, because this finding sits on the sink line, not the route line (`CLAUDE.md`, decisions).

## 11. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/sql_injection.py` | The rule: the sink, the sanitizers and the finding text |
| `engine/secureflow/taint.py` | The shared tracker: sources, spread, sanitizers, one finding per route |
| `engine/main.py` | Runs the rule in every scan |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type, so the corpus score counts it |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` gives the type its group name in the results list |
| `docs/04-findings.schema.json` | The result format (the type and the class `unsafe_input`) |
| `engine/tests/fixtures/sqli_app/app.py` | The sample app, one route per case |
| `engine/tests/test_sql_injection.py`, `engine/tests/test_taint.py` | The tests |
| `corpus/app_04_blog/` | The corpus app with the real example |

## 12. What the tests prove (`test_sql_injection.py`, 20 tests, and `test_taint.py`, 9 tests)

- `test_exactly_the_unsafe_routes_are_flagged` and `test_safe_queries_are_not_flagged`: the 11 unsafe routes of `sqli_app` are flagged, the 6 safe ones (`?` and `%s` placeholders, parameters kept in a variable, `int()`, fixed SQL) are not. `float()` is checked by its own test below.
- `test_finding_fields_and_line_of_the_query`, `test_the_source_is_named_in_the_explanation`, `test_each_finding_has_its_own_key_and_the_output_follows_the_schema`: the finding has the right fields, line, source name and schema.
- `test_lower_and_other_string_methods_do_not_clean_a_value`, `test_an_unknown_function_does_not_clean_a_value`: only real cleaning counts.
- `test_float_cleans_a_value_like_int`, `test_a_value_set_again_from_a_cleaned_one_is_clean_afterwards`, `test_a_query_before_the_cleaning_is_still_flagged`, `test_cleaning_inside_an_if_is_not_trusted`: the order and place of cleaning matter.
- `test_sql_built_up_with_plus_equals`, `test_executemany_counts_as_a_query`, `test_a_value_only_in_the_parameters_is_not_flagged`: the ways SQL text is built and the parameters rule.
- `test_one_finding_per_route_at_the_first_unsafe_query`, `test_a_url_variable_with_an_int_converter_is_not_a_source`, `test_a_url_variable_the_function_does_not_take_is_ignored`, `test_a_name_from_another_function_is_not_followed`: edge cases of the tracker.
- `test_a_route_with_login_protection_is_checked_too`, `test_other_rules_are_not_changed_by_the_new_rule`: a logged-in route is checked as well, and the access rules still give the same results.
- `test_taint.py`: the shared tracker itself (sources, spread, sanitizers, URL variables) is tested apart from any rule.

## 13. Questions a panel might ask

**Why is `.lower()` not a sanitizer?**  
Changing the letters does not remove the SQL. `' or '1'='1` is just as dangerous in lower case. Only turning the value into a number removes the danger.

**Why look only at the first argument of `execute`?**  
The first argument is the SQL text. The second argument is data that the database driver sends separately; it cannot become SQL. Flagging it would be a false alarm.

**Why is a logged-in route checked too?**  
Login answers *who you are*, not *what you typed*. Any user, including a normal one, can type SQL.

**Does SecureFlow run the app?**  
No. It reads the code as a tree (`ast`) and never runs it. A live test is FYP-2.

**Why High and not Medium?**  
The visitor controls the query text, so the possible damage is data theft or change. Every unsafe input finding is High.

**What does it miss?**  
ORM queries, `text(...)`, helper functions, and anything stored in the database first. These are listed in part 9.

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
