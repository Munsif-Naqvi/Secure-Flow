# The hardcoded secret rule (`hardcoded_secret`): how it works

This document explains the `hardcoded_secret` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a password, key or token is written straight into the code as a fixed string, for example `app.secret_key = "my-real-key"`. Anyone who can read the code, including everyone who can see the repository on GitHub, can read it. The rule finds these assignments and **never prints the secret itself**.

The exact rule is in `docs/03-detection-rules.md`, part 11a. The code is `engine/secureflow/secrets.py`. This document explains both.

---

## 1. Why this rule was needed

The other rules look at **routes**: who may open a page, and what a visitor types into it. A secret written in the code has nothing to do with any route, so none of them can see it. It is a third kind of problem, with its own class: `exposed_secret`.

It matters in practice. Flask signs the login cookie (the session) with `app.secret_key`. Whoever knows the key can make a cookie that says "I am user 1" and walk in without a password. It is also one of the most common secret mistakes in student and tutorial apps.

The corpus apps have it:

```python
app = Flask(__name__)
app.secret_key = 'super-secret-key-for-dev'
```

The safe way reads the value from the environment, so it is not in the code:

```python
app.secret_key = os.environ["SECRET_KEY"]
```

## 2. The rule in one sentence

A secret is flagged when a **plain string** is assigned to a name that **says it is a secret** (or the string has the shape of an AWS access key), and the string is a **real-looking value**, not empty and not a placeholder.

The rule answers it in four small parts: **where** it looks, the **name**, the **value**, and what is **not** flagged.

## 3. Part one: where it looks (the assignment)

The engine reads each parsed Python file as a tree (`ast`) and looks at these assignments of a plain string:

| Written as | Example |
|---|---|
| A name, also inside a class or a function | `API_KEY = "..."`, `class Config: SECRET_KEY = "..."` |
| An attribute called `secret_key` on anything | `app.secret_key = "..."` |
| An attribute of `app`, `config`, `settings` and similar names | `config.API_KEY = "..."` |
| A key of `app.config` or `os.environ` | `app.config["SECRET_KEY"] = "..."` |
| A keyword of `app.config.update(...)` or `app.config.from_mapping(...)` | `app.config.update(JWT_SECRET="...")` |
| An assignment with a type | `API_KEY: str = "..."` |

Anything else is not looked at. Other attributes (`user.password = "x"`), other dictionaries (`data["password"] = "x"`) and `app.config.x = "..."` are skipped on purpose: they are often test data or form fields, and a wrong flag is worse than a missed one here.

## 4. Part two: does the name say it is a secret?

The name is cut into words (`dbPassword` becomes `db`, `password`; `API_KEY` becomes `api`, `key`). The name says "secret" when:

- it has one of the words `secret`, `password`, `passwd`, `passphrase`, `token`; **or**
- it has the word `key` **together with** `api`, `private`, `access`, `auth`, `encryption`, `signing`, `master` or `jwt`.

`key` alone is not enough, because `CACHE_KEY = "users:list"` is not a secret. And a name that **ends** like a label or a setting is never a secret, even if it has a secret word: `PASSWORD_FIELD`, `TOKEN_URL`, `SECRET_KEY_ENV` (the *name* of an environment variable), `RESET_TOKEN_TTL`, `PASSWORD_HINT`. The list of endings is in `engine/secureflow/secrets.py`.

## 5. Part three: is the value a real value?

When the name says "secret", the value must look like a real secret. These are **not** real values:

- an empty or blank string;
- a string with spaces (`"Use at least 8 characters"` is a message for people);
- an obvious placeholder: `changeme` (also `change-me`, `change_me`), the word `dev` on its own, anything starting `your-` or `your_`, `<put the key here>`, `${SECRET_KEY}`, `{{ secret }}`, and strings made only of `x`, `*`, `.`, `#`, `-` or `_`.

A longer string that only *contains* a placeholder word, such as `super-secret-key-for-dev`, is a real-looking value and is flagged.

There is one more way to be flagged: the value alone. A string that is exactly `AKIA` followed by 16 capital letters or digits has the shape of an AWS access key id. It is flagged **whatever the name is**.

## 6. Part four: what is not flagged

- A value **read from the environment**: `os.environ["X"]`, `os.environ.get("X")`, `os.getenv("X")`. The secret is not in the code.
- **`os.getenv("SECRET_KEY", "dev")` is not flagged.** This was decided on purpose. The real value comes from the environment, and `"dev"` is a placeholder. It is a **known limit**: if the default were a real secret, it would be missed.
- A value that is not a plain string: an f-string, a `+` of two strings, a function call, a number, `None`.

Rule of thumb used in the whole project: when we are not sure, we say less. A few correct findings are better than many that make the developer stop trusting the tool.

## 7. The finding

| Field | Value |
|---|---|
| `problem_class` | `exposed_secret` |
| `problem_type` | `hardcoded_secret` |
| `severity` | High |
| `finding_status` | `unconfirmed` |
| `url_path` | `""` (the empty string: a secret belongs to no route) |
| `file_path`, `line_number` | the file and the line of the assignment |
| `finding_match_key` | a hash of the **name**, the type and the file, so two secrets in one file get two keys |

The explanation names the setting and **never the value**:

> A fixed value is written in the code for `app.secret_key` on line 7. Anyone who can read the code, including everyone who can see the repository, can read it, and a secret that was ever pushed to GitHub should be treated as leaked. Read it from the environment instead (for example `os.environ["NAME"]`) and replace the value that is already in the code. SecureFlow does not show the value. This was found by reading the code and has not been tested live.

For the AWS shape, the first sentence says: "A value that looks like an AWS access key id is written in the code, assigned to `service_id` on line N."

Two tests check that the value never appears anywhere in the result: one with the fixture's fake values, and one with a new, unusual value written to a temporary folder.

## 8. Where this fits in one scan

1. The engine finds the Python files and reads each as a tree. It never runs them.
2. The route rules run on the routes.
3. This rule runs on **every parsed file**, not on routes. So a secret in `config.py`, which has no routes, is found too.
4. The `.env` rule (`docs/19-env-file-not-ignored.md`) runs next, on the project folder.
5. The findings are sorted by file and line and printed as JSON. The extension shows the file name where a route would be, because `url_path` is empty.

## 9. Honest limits (say these to the panel)

- Only Python **assignments** of a plain string are read. A secret in a `.yaml`, `.json`, `.js` or `.ini` file, inside an SQL string, in a dictionary literal, or built with `+` or an f-string, is not found. (The corpus app `app_02_admin_cms` has a key inside an SQL `INSERT` string: this rule does not see it.)
- By value, only the AWS key shape is recognised. A Stripe or GitHub token in a variable with a harmless name is missed.
- `os.getenv("X", "dev")` is not flagged, even if the default is a real secret.
- A secret that was already pushed to GitHub is not detected as such. The explanation tells the developer to treat any pushed secret as leaked and to change it.
- Test files are scanned like any other file, so a fake key in a test is flagged. The developer decides.
- Like every code-only result, the finding is Unconfirmed.

## 10. Results on the corpus

- Every corpus app writes `app.secret_key` as a fixed string, so each `ground_truth.json` has `{ "url_path": "", "problem_type": "hardcoded_secret" }` in `should_flag`, and each is found.
- That includes `app_05_safe_control`, which therefore has **1 real problem**. It is a safe control for the access rules, not for secrets.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm (the older `/user/profile` in `app_02_admin_cms`, not this rule).
- The sample app `secrets_app` flags exactly 7 assignments and leaves 16 look-alikes alone.

## 11. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/secrets.py` | The rule: name test, value test, assignment finder, finding text |
| `engine/main.py` | Runs the rule in every scan |
| `engine/secureflow/rules.py` | `match_key(...)`, the hash used for `finding_match_key` |
| `docs/04-findings.schema.json` | The class `exposed_secret` and the type `hardcoded_secret` |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` names the group; the card shows the file name when `url_path` is empty |
| `engine/tests/fixtures/secrets_app/app.py` | The sample app, one assignment per case |
| `engine/tests/test_secrets.py`, `engine/tests/test_schema_secrets.py` | The tests |
| `corpus/app_0X_*/ground_truth.json` | The corpus entries |

## 12. What the tests prove (`test_secrets.py`, 48 tests, and `test_schema_secrets.py`, 3 tests)

- The sample app flags **exactly** 7 assignments (a fixed `app.secret_key`, `app.config["SECRET_KEY"]`, `API_KEY`, `DB_PASSWORD`, an AWS-shaped value, a class attribute, a `config.update` keyword) and nothing else.
- Each finding has the right class, type, severity, status, empty `url_path`, file and line. The line really holds the assignment.
- Match keys are different for different secrets and do not change between scans.
- The result passes the schema.
- **The secret value never appears in the result**, for the fixture and for a new value.
- 12 more flagged cases (camelCase names, `PRIVATE_KEY`, a class attribute, a type annotation, `os.environ[...] = ...`, the AWS shape with a harmless name, two names with one value).
- 24 not-flagged cases (empty, blank, seven placeholders, two ways of reading the environment, an f-string, a `+`, a number, harmless names, `CACHE_KEY`, label endings, a plain dictionary, `user.password`, an AWS shape one character too short).
- A secret in a file with no routes is found; the same name in two files gets two keys.
- `test_schema_secrets.py`: the schema accepts the two new types with an empty `url_path` and still rejects an unknown class.

## 13. Questions a panel might ask

**Why do you not print the secret?**  
A report that contains the secret is a second place where the secret leaks. The name and the line are enough for the developer to find it.

**Why is `os.getenv("SECRET_KEY", "dev")` not flagged?**  
The real value comes from the environment, and `"dev"` is an obvious placeholder. Flagging it would give a false alarm on many correct apps. We list it as a known limit.

**Why is `key` alone not enough?**  
`CACHE_KEY`, a dictionary key or a sort key are not secrets. `key` counts only with a word such as `api` or `private`.

**Why does the rule flag a value by its shape only for AWS?**  
`AKIA` plus 16 characters is a very specific shape with almost no false alarms. Looking for other shapes (random-looking strings) would flag many harmless values.

**Why is `url_path` empty?**  
A secret is not part of any route. The schema allows an empty string for this class, and the extension then shows the file name.

**Does it check that the secret is still valid?**  
No. It does not run or contact anything. It only reads the code.

## Words used here

| Word | Meaning |
|---|---|
| *Secret* | A password, key or token. |
| *Placeholder* | A value that is clearly not real, such as `changeme` or `dev`. |
| *Exposed secret* | The problem class for secrets that can be read by people who should not read them. |
| *Unconfirmed* | The label every suspect gets for now. Only a live test (FYP-2) can confirm one. |
| *AST* | A tree of the code's parts, made by Python's `ast` module. It lets us read code without running it. |
