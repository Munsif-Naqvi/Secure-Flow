# The `.env` file rule (`env_file_not_ignored`): how it works

This document explains the `env_file_not_ignored` rule from start to finish: why it exists, what it looks for, how the engine decides, and where it can be wrong. It is written so it still makes sense weeks later without the chat history.

Short version: a `.env` file usually holds passwords and keys. If `.gitignore` does not tell git to ignore it, the file can be committed and pushed to GitHub with the rest of the code. The rule finds `.env` files that git would **not** ignore, and **never prints what is inside**.

The exact rule is in `docs/03-detection-rules.md`, part 11b. The code is `engine/secureflow/env_file.py`. This document explains both.

---

## 1. Why this rule was needed

`.env` files exist so that secrets stay **out** of the code (`docs/18-hardcoded-secret.md`). They only help if they also stay out of the repository. The usual protection is one line in `.gitignore`:

```
.env
```

A new project often has the `.env` file before it has that line, or has no `.gitignore` at all. Then `git add .` puts the secrets into the repository. This is not a route problem, so it has its own class, `exposed_secret`, and its findings have an empty `url_path`.

## 2. The rule in one sentence

A `.env` file is flagged when **git would not ignore it**, judged by reading the project's `.gitignore` files the way git reads them.

The rule answers it in four small parts: **find** the files, **ask** `.gitignore`, **decide** the severity, and write the **finding**.

## 3. Part one: finding the `.env` files

The engine walks the project folder (skipping `.git`, `venv`, `.venv`, `env`, `node_modules`, `__pycache__` and `.secureflow`, like the other rules) and picks every **file** named:

- `.env`, or
- `.env.<something>`: `.env.production`, `.env.local`, `.env.test`, ...

These are skipped because they are meant to be committed: `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.default`, `.env.defaults`. A **folder** named `.env` (some people name a virtual environment that way) is not a file and is never flagged.

## 4. Part two: asking `.gitignore` the way git does

For each `.env` file, the engine reads every `.gitignore` from the project folder **down to the folder of that file** (a `.gitignore` in a different sub-folder does not count). Then it applies git's rules:

- Blank lines and lines starting with `#` are skipped.
- **The last matching line wins.**
- A line starting with `!` takes a file back out of the ignored list. So `.env*` followed by `!.env` does **not** ignore `.env`.
- A pattern without a slash (`.env`) matches that name in any folder below the `.gitignore`. A pattern with a leading `/` or a `/` in the middle (`/.env`, `config/.env`) is tied to the folder of that `.gitignore`.
- `*` and `?` never match a `/`; `**` may. `[abc]` is a character class.
- A pattern ending in `/` matches folders only (`.env/` does not ignore a file called `.env`). A file inside an ignored folder (`config/` ignores `config/.env`) is ignored, and nothing inside can be taken back.
- A deeper `.gitignore` is read after a higher one, so it can put a file back with `!`.

The matcher was checked against the real `git check-ignore` on **1,120 combinations** of patterns and paths (including all the cases above) and gave the same answer every time.

## 5. Part three: how serious is it? (High or Medium)

This is the **only** use of what is inside the file. The engine reads the file (at most 200 KB), looks at each `NAME=value` line (also `export NAME=value`, quotes, and a trailing ` # comment`), and applies the same test as the `hardcoded_secret` rule: does the name say it is a secret, and is the value real-looking (not empty, not a placeholder, no spaces), or is the value shaped like an AWS key?

- **High:** at least one line passes, so the file holds something that looks like a real secret.
- **Medium:** none passes (an empty file, comments only, empty values, `changeme`, `DEBUG=true`). The file is still flagged, because `.env` files often get real secrets added later.

The values are read and dropped. **Nothing from inside the file is put in the result.** Two tests check this.

## 6. The finding

| Field | Value |
|---|---|
| `problem_class` | `exposed_secret` |
| `problem_type` | `env_file_not_ignored` |
| `severity` | High or Medium (part 5) |
| `finding_status` | `unconfirmed` |
| `url_path` | `""` (a file belongs to no route) |
| `file_path` | the `.env` file, relative to the project, with forward slashes (`.env`, `config/.env.local`) |
| `line_number` | `1` (the whole file is the problem, and the schema needs a number of 1 or more) |
| `finding_match_key` | a hash of the type and the file path |

The explanation says **why** git does not ignore the file. There are three cases:

1. *There is no .gitignore file in the project.*
2. *No line in .gitignore matches it.*
3. *A `!` line puts it back:* the explanation shows the line and where it is (for example `!.env` on line 3 of `.gitignore`), and the advice is to remove that line.

Then it explains that the file can end up on GitHub, how to fix it (add the name to `.gitignore`), and that if it was ever committed it must also be removed from git and the secrets changed.

## 7. Where this fits in one scan

1. The engine finds the Python files and runs the route rules.
2. The `hardcoded_secret` rule runs on the parsed files.
3. This rule runs on the **project folder**, not on Python files, so it works even in a folder with no Python file at all (the scan then lists 0 files and still finds the `.env`).
4. The findings are sorted by file and line and printed as JSON. The extension shows the file name in the card, because `url_path` is empty.

## 8. Honest limits (say these to the panel)

- `.gitignore` files **above** the scanned folder are not read. If the developer opens a sub-folder of a repository whose ignore line is in the parent, the file can be flagged although git would ignore it. (When unsure, flag.)
- `.git/info/exclude` and the user's global ignore file are not read.
- The rule cannot know if the file was **already committed**. Ignoring a file does not remove it from history; the explanation says so.
- Only `.env` and `.env.<name>` are looked at, written in lower case. A secrets file with another name (`secrets.json`, `config.ini`, `.ENV`) is not.
- Names in `.gitignore` are compared with exact case. Git on Windows and macOS usually ignores case, so there a pattern such as `.ENV` could ignore `.env` in git although the rule flags it.
- Like every code-only result, the finding is Unconfirmed.

## 9. Results on the corpus

- `corpus/app_01_ecommerce/.env` (fake values, and the app has no `.gitignore`) is flagged: `env_file_not_ignored`, High, `.env`, line 1. It is listed in `should_flag` with `url_path` `""`.
- The whole corpus: 17 real problems, 17 found, 0 missed, 1 false alarm (the older `/user/profile` in `app_02_admin_cms`, not this rule).
- The two committed sample folders: `env_missing` (a `.env` and no `.gitignore`, flagged) and `env_negated` (a `.gitignore` with `.env*` then `!.env`, flagged, and the explanation names the `!` line).

## 10. Files involved

| File | What it does |
|---|---|
| `engine/secureflow/env_file.py` | The rule: finding the files, the `.gitignore` reader, the severity, the finding text |
| `engine/secureflow/secrets.py` | `reason(...)`, the name and value test reused for the severity |
| `engine/main.py` | Runs the rule in every scan |
| `docs/04-findings.schema.json` | The type `env_file_not_ignored` |
| `engine/score.py` | `CHECKED_PROBLEM_TYPES` includes the type |
| `extension/src/resultsView.ts` | `PROBLEM_TYPES` names the group |
| `engine/tests/fixtures/env_missing/`, `env_negated/` | The two committed sample folders |
| `engine/tests/test_env_file.py` | The tests |
| `corpus/app_01_ecommerce/.env`, its `ground_truth.json` | The corpus example |

## 11. What the tests prove (`test_env_file.py`, 63 tests)

Git refuses to commit a `.env` that a `.gitignore` ignores, so only the two flagged cases are committed folders. Every "not flagged" case is written by the test to a temporary folder.

- **The two sample folders:** both are flagged, the explanation says why (no `.gitignore`, or the `!` line with its line number), the result passes the schema, and the secret value never appears. A new unusual value in a temporary folder never appears either, and neither does its name.
- **Ignored (not flagged):** 11 different `.gitignore` files (`.env`, `.env*`, `*.env`, `/.env`, `**/.env`, Windows line ends, a byte order mark, comments, a `!` line that does not match, `.e?v`, `.[e]nv`), `.env.production` with `.env*`, folder lines (`config/`, `config/.env`, `/config/*`, `config/**`, `**/config/.env`), a line without a slash covering sub-folders, and a `.gitignore` in the same sub-folder.
- **Not ignored (flagged):** an empty `.gitignore`, other lines only, a commented-out line, `.env/` (folders only), different names, a different place, `.env.production` with only `.env`, a leading-slash line that covers only the top folder, a `.gitignore` in another sub-folder, and a nested `!.env` that puts the file back.
- **The last matching line wins:** `.env`, `!.env`, `.env` ignores; `.env`, `!.env` does not.
- **File names:** six example names are skipped; four other names are flagged; a folder named `.env`, and `venv/` and `node_modules/`, are skipped; a sub-folder file gets its relative path.
- **Severity:** 11 contents (real-looking values, `export`, quotes, a trailing comment, the AWS shape: High; comments, an empty file, an empty value, `changeme`, harmless settings: Medium).
- Two `.env` files make two findings with different keys; the key does not change between scans; a project with no `.env` has no finding.

## 12. Questions a panel might ask

**Why do you read the `.gitignore` yourself instead of asking git?**  
The engine must work on any folder, also one that is not a repository yet, and must not run other programs. Reading the file is enough, and we checked our reading against real git on 1,120 cases.

**Why is a `!` line flagged?**  
Because it can undo an earlier ignore line, and that is easy to miss. The explanation shows the exact line so the developer can fix it.

**Why is `.env.example` skipped?**  
It is the file that is *meant* to be committed, with fake or empty values.

**Why High or Medium and not just one level?**  
A file full of real-looking passwords is more urgent than an empty one. The values are only used to choose, and are never shown.

**Why is `line_number` 1?**  
The whole file is the problem, and the result format needs a line number of at least 1.

**What if the `.env` file is already on GitHub?**  
Adding it to `.gitignore` does not remove it from history. The explanation tells the developer to remove it from git and change the secrets.

## Words used here

| Word | Meaning |
|---|---|
| *`.env` file* | A text file of `NAME=value` lines, read by the app at start. |
| *`.gitignore`* | A list of patterns telling git which files not to commit. |
| *Negation (`!`)* | A line that takes a file back out of the ignored list. |
| *Exposed secret* | The problem class for secrets that can be read by people who should not read them. |
| *Unconfirmed* | The label every suspect gets for now. Only a live test (FYP-2) can confirm one. |
