"""The env_file_not_ignored rule (docs/03-detection-rules.md part 11b; walkthrough docs/19-env-file-not-ignored.md).

A `.env` file usually holds passwords and keys. If `.gitignore` does not list
it, it can end up on GitHub with the rest of the code.

The rule:
1. FIND every file named `.env` or `.env.<something>` (for example
   `.env.production`) in the project. `.env.example`, `.env.sample`,
   `.env.template`, `.env.dist` and `.env.defaults` are meant to be committed,
   so they are skipped. A folder named `.env` (a virtual environment) is not a file.
2. ASK .gitignore the way git does: every `.gitignore` from the project folder
   down to the folder of the .env file is read, and the LAST line that matches
   wins. A line starting with `!` takes a file back out of the ignored list,
   so `.env*` followed by `!.env` does NOT ignore `.env`.
3. FLAG the file when git would not ignore it. The explanation says whether
   there is no .gitignore, no line matches, or a `!` line puts it back.
4. SEVERITY: High when the file holds a value that looks like a real secret
   (same test as the hardcoded_secret rule), Medium otherwise. This is the ONLY
   use of what is inside the file. The values are NEVER put in the result.

Known limits: .gitignore files above the scanned folder, `.git/info/exclude`
and the global ignore file are not read; whether the file was already
committed is not known.
"""

import os
import re

from secureflow.rules import match_key
from secureflow.secrets import reason

SKIPPED_FOLDERS = {".git", ".venv", "venv", "env", "__pycache__", "node_modules", ".secureflow"}
EXAMPLE_ENDINGS = {"example", "sample", "template", "dist", "defaults", "default"}
MAX_ENV_BYTES = 200_000  # a .env file is small; do not read huge files


# ---------------------------------------------------------------------------
# Which files are .env files
# ---------------------------------------------------------------------------

def is_env_file_name(name):
    if name == ".env":
        return True
    return name.startswith(".env.") and name.rsplit(".", 1)[-1].lower() not in EXAMPLE_ENDINGS


def find_env_files(project_path):
    """Relative paths (forward slashes) of the .env files in the project, sorted."""
    found = []
    for folder, subfolders, files in os.walk(project_path):
        subfolders[:] = [name for name in subfolders if name not in SKIPPED_FOLDERS]
        for name in files:  # a folder called .env is in `subfolders`, not here
            if is_env_file_name(name):
                relative = os.path.relpath(os.path.join(folder, name), project_path)
                found.append(relative.replace(os.sep, "/"))
    return sorted(found)


# ---------------------------------------------------------------------------
# .gitignore, the way git reads it
# ---------------------------------------------------------------------------

class IgnoreLine:
    """One usable line of one .gitignore file."""

    def __init__(self, text, line_number, source, base, negated, dir_only, anchored, regex):
        self.text = text                # the line as written, for the explanation
        self.line_number = line_number
        self.source = source            # relative path of the .gitignore file
        self.base = base                # folder of that .gitignore, relative to the project ("" = top)
        self.negated = negated
        self.dir_only = dir_only
        self.anchored = anchored
        self.regex = regex

    def matches(self, path, is_dir):
        """Does this line match `path` (relative to the project)? A line without a slash matches by name."""
        if self.dir_only and not is_dir:
            return False
        if self.base:
            if not path.startswith(self.base + "/"):
                return False
            path = path[len(self.base) + 1:]
        subject = path if self.anchored else path.rsplit("/", 1)[-1]
        return self.regex.fullmatch(subject) is not None


def glob_to_regex(pattern):
    """A gitignore glob as a regular expression: * and ? never match a slash, ** may."""
    out = []
    i = 0
    while i < len(pattern):
        char = pattern[i]
        if pattern.startswith("**/", i) and (i == 0 or pattern[i - 1] == "/"):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i) and i > 0 and pattern[i - 1] == "/" and i + 2 == len(pattern):
            out.append(".*")
            i += 2
        elif char == "*":
            out.append("[^/]*")
            i += 1
            while i < len(pattern) and pattern[i] == "*":
                i += 1
        elif char == "?":
            out.append("[^/]")
            i += 1
        elif char == "[":
            end = pattern.find("]", i + 2)
            if end == -1:
                out.append(re.escape(char))
                i += 1
            else:
                body = pattern[i + 1:end]
                body = "^" + body[1:] if body[:1] in ("!", "^") else body
                out.append("[" + body.replace("\\", "\\\\") + "]")
                i = end + 1
        elif char == "\\" and i + 1 < len(pattern):
            out.append(re.escape(pattern[i + 1]))
            i += 2
        else:
            out.append(re.escape(char))
            i += 1
    return re.compile("".join(out))


def parse_gitignore(text, source, base):
    """The usable lines of one .gitignore file, in order."""
    lines = []
    for number, raw in enumerate(text.lstrip("\ufeff").splitlines(), start=1):
        line = raw.rstrip(" \t") if not raw.endswith("\\ ") else raw
        if line == "" or line.startswith("#"):
            continue
        written = line
        negated = line.startswith("!")
        if negated:
            line = line[1:]
        elif line.startswith("\\#") or line.startswith("\\!"):
            line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/")
        if line == "":
            continue
        anchored = "/" in line
        line = line.lstrip("/")
        lines.append(IgnoreLine(written, number, source, base, negated, dir_only, anchored, glob_to_regex(line)))
    return lines


def read_gitignores(project_path, env_folder):
    """The IgnoreLines from the project folder down to `env_folder`, top first.

    Returns (lines, found_any): found_any tells whether there is a .gitignore at all.
    """
    lines = []
    found_any = False
    parts = [part for part in env_folder.split("/") if part]
    for depth in range(len(parts) + 1):
        base = "/".join(parts[:depth])
        gitignore = os.path.join(project_path, *parts[:depth], ".gitignore")
        if os.path.isfile(gitignore):
            found_any = True
            try:
                with open(gitignore, "r", encoding="utf-8", errors="replace") as handle:
                    text = handle.read()
            except OSError:
                continue
            source = (base + "/" if base else "") + ".gitignore"
            lines += parse_gitignore(text, source, base)
    return lines, found_any


def ignore_status(path, ignore_lines):
    """How git treats `path`: ("ignored", None), or ("not ignored", the `!` line that put it back or None)."""
    parts = path.split("/")
    for depth in range(1, len(parts) + 1):
        current = "/".join(parts[:depth])
        is_dir = depth < len(parts)
        ignored = False
        put_back = None
        for line in ignore_lines:
            if line.matches(current, is_dir):
                if line.negated:
                    if ignored:
                        put_back = line
                    ignored = False
                else:
                    ignored = True
                    put_back = None
        if ignored:
            return "ignored", None  # inside an ignored folder nothing can be taken back out
        if not is_dir:
            return "not ignored", put_back
    return "not ignored", None


# ---------------------------------------------------------------------------
# What is inside the .env file (only to choose High or Medium)
# ---------------------------------------------------------------------------

def holds_real_looking_secret(disk_path):
    """True when some line is NAME=value with a secret-looking name and a real-looking value.

    The values are read and dropped. Nothing from inside the file is returned.
    """
    try:
        with open(disk_path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read(MAX_ENV_BYTES)
    except OSError:
        return False
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("export "):
            line = line[len("export "):]
        if line == "" or line.startswith("#") or "=" not in line:
            continue
        name, value = line.split("=", 1)
        value = value.strip()
        if value[:1] in ("'", '"') and value.endswith(value[:1]) and len(value) >= 2:
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].strip()
        if reason(name.strip(), value):
            return True
    return False


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(file_path, found_any_gitignore, put_back, severity):
    if put_back is not None:
        why = ("A `!` line puts it back: `" + put_back.text + "` (line " + str(put_back.line_number)
               + " of " + put_back.source + ") takes it out of the ignored list after an earlier line ignored it.")
    elif found_any_gitignore:
        why = "No line in .gitignore matches it."
    else:
        why = "There is no .gitignore file in the project."
    if severity == "High":
        inside = "It holds at least one value that looks like a real secret."
    else:
        inside = "SecureFlow found no value in it that looks like a real secret, but .env files often get secrets added later."
    if put_back is not None:
        fix = "Remove that `!` line, or ignore the file again after it."
    else:
        fix = "Add `" + file_path.rsplit("/", 1)[-1] + "` to .gitignore."
    return (
        "The file `" + file_path + "` is not ignored by git. " + why + " " + inside + " "
        "A .env file usually holds passwords and keys, and while git does not ignore it, it can end up on GitHub "
        "with the rest of the code. " + fix + " If it was ever committed, also remove it from git and change "
        "the secrets in it. SecureFlow does not show what is inside. "
        "This was found by reading the files and has not been tested live."
    )


def make_finding(file_path, put_back, found_any_gitignore, severity):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        "finding_match_key": match_key("", "env_file_not_ignored", file_path),
        "problem_class": "exposed_secret",
        "problem_type": "env_file_not_ignored",
        "severity": severity,
        "finding_status": "unconfirmed",
        "url_path": "",  # a file belongs to no route
        "file_path": file_path,
        "line_number": 1,  # the whole file is the problem
        "explanation": explanation(file_path, found_any_gitignore, put_back, severity),
    }


def env_file_findings(project_path):
    """The findings of this rule for the project folder."""
    findings = []
    for file_path in find_env_files(project_path):
        folder = file_path.rsplit("/", 1)[0] if "/" in file_path else ""
        ignore_lines, found_any = read_gitignores(project_path, folder)
        status, put_back = ignore_status(file_path, ignore_lines)
        if status == "ignored":
            continue
        severity = "High" if holds_real_looking_secret(os.path.join(project_path, *file_path.split("/"))) else "Medium"
        findings.append(make_finding(file_path, put_back, found_any, severity))
    return findings
