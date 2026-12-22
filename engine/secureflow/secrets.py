"""The hardcoded_secret rule (docs/03-detection-rules.md part 11a; walkthrough docs/18-hardcoded-secret.md).

A hardcoded secret is a password, key or token written straight into the code
as a fixed string. Anyone who can read the code, including everyone who can see
the repository on GitHub, can read it too.

The rule reads each file's AST and looks at assignments of a plain string:
1. WHERE: a name (`API_KEY = "..."`), `app.secret_key = "..."`,
   `app.config["SECRET_KEY"] = "..."`, `os.environ["X"] = "..."`, and the
   keywords of `app.config.update(...)` / `app.config.from_mapping(...)`.
   Other attributes and other dictionaries are not looked at.
2. FLAG when the name says it is a secret (it has the word secret, password,
   passwd, passphrase or token, or key together with api, private, access, auth,
   encryption, signing, master or jwt) and the value is a fixed string.
3. FLAG when the value looks like an AWS access key id (AKIA and 16 more
   characters), whatever the name is.
4. DO NOT FLAG: values read from the environment (`os.environ[...]`,
   `os.getenv(...)`, even `os.getenv("X", "dev")`), empty strings, obvious
   placeholders (changeme, dev, your-secret-key, <...>, ${...}), values with
   spaces (messages, not secrets), and names that end like a label or setting
   (_url, _field, _name, _header, ...).

The secret itself is NEVER put in the result: only the name and the line.
Like the other rules, this only reads the code. Every finding is "unconfirmed".
"""

import ast
import re

from secureflow.rules import match_key

# A name that has one of these words is a secret.
SECRET_WORDS = {"secret", "secrets", "password", "passwd", "passphrase", "token", "apikey"}
# "key" alone is too common (CACHE_KEY, a dictionary key), so it needs one of these.
KEY_QUALIFIERS = {"api", "private", "access", "auth", "encryption", "signing", "master", "jwt"}
# A name that ends with one of these is a label or a setting, not a secret.
NOT_A_SECRET_ENDINGS = {
    "url", "uri", "path", "file", "name", "field", "header", "label", "prompt", "hint",
    "message", "msg", "text", "title", "description", "placeholder", "type", "length",
    "min", "max", "size", "ttl", "lifetime", "expires", "expiry", "timeout", "seconds",
    "minutes", "hours", "days", "endpoint", "route", "param", "params", "env", "var", "variable",
}
PLACEHOLDERS = {"changeme", "change-me", "change_me", "dev", "your-secret-key", "your_secret_key"}
AWS_KEY = re.compile(r"AKIA[0-9A-Z]{16}")
CONFIG_METHODS = {"update", "from_mapping"}
# `x.attr = "..."` is looked at only when x is one of these names (or attr is secret_key).
ATTRIBUTE_BASES = {"app", "application", "config", "settings", "cfg"}


# ---------------------------------------------------------------------------
# Is this name a secret? Is this value a real value?
# ---------------------------------------------------------------------------

def name_words(name):
    """'API_KEY' -> ['api', 'key'];  'dbPassword' -> ['db', 'password']."""
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return [word for word in spaced.lower().split("_") if word]


def looks_secret(name):
    words = name_words(name)
    if not words or words[-1] in NOT_A_SECRET_ENDINGS:
        return False
    if SECRET_WORDS & set(words):
        return True
    return "key" in words and bool(KEY_QUALIFIERS & set(words))


def is_placeholder(value):
    text = value.strip().lower()
    if text in PLACEHOLDERS:
        return True
    if "changeme" in text or "change-me" in text or "change_me" in text:
        return True
    if text.startswith(("your-", "your_")):
        return True
    if (text.startswith("<") and text.endswith(">")) or (text.startswith("${") and text.endswith("}")):
        return True
    if text.startswith("{{") and text.endswith("}}"):
        return True
    return len(text) >= 3 and set(text) <= set("x*.#-_")


def is_real_looking(value):
    """A non-empty, single-word string that is not an obvious placeholder."""
    if value.strip() == "" or re.search(r"\s", value):
        return False
    return not is_placeholder(value)


def reason(name, value):
    """'aws' (the value looks like an AWS key), 'named' (the name says secret) or None."""
    if AWS_KEY.fullmatch(value):
        return "aws"
    if looks_secret(name) and is_real_looking(value):
        return "named"
    return None


# ---------------------------------------------------------------------------
# Finding the assignments
# ---------------------------------------------------------------------------

def target_names(target):
    """(label, name) for an assignment target we look at, or None.

    The label is what the explanation shows (app.config["SECRET_KEY"]); it
    never contains the value. The name is what decides if it looks secret.
    """
    if isinstance(target, ast.Name):
        return target.id, target.id
    if isinstance(target, ast.Attribute):
        base = target.value
        if target.attr == "secret_key" or (isinstance(base, ast.Name) and base.id.lower() in ATTRIBUTE_BASES):
            return ast.unparse(target), target.attr
        return None
    if isinstance(target, ast.Subscript):
        key = target.slice
        base = target.value
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str) and isinstance(base, ast.Attribute)):
            return None
        is_config = base.attr == "config"
        is_environ = base.attr == "environ" and isinstance(base.value, ast.Name) and base.value.id == "os"
        if is_config or is_environ:
            return ast.unparse(target), key.value
    return None


def string_value(node):
    """The text of a plain string node, or None for anything else (f-strings, calls, ...)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def assignments(tree):
    """(label, name, value, line) for every string assigned to a name we look at."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            value = string_value(node.value)
            if value is None:
                continue
            for target in node.targets:
                names = target_names(target)
                if names:
                    yield names[0], names[1], value, node.lineno
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            value = string_value(node.value)
            names = target_names(node.target) if value is not None else None
            if names:
                yield names[0], names[1], value, node.lineno
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in CONFIG_METHODS \
                    and isinstance(func.value, ast.Attribute) and func.value.attr == "config":
                for keyword in node.keywords:
                    value = string_value(keyword.value)
                    if keyword.arg and value is not None:
                        yield keyword.arg, keyword.arg, value, keyword.value.lineno


# ---------------------------------------------------------------------------
# The finding
# ---------------------------------------------------------------------------

def explanation(label, line, why):
    if why == "aws":
        what = "A value that looks like an AWS access key id is written in the code, assigned to `" + label + "` on line "
    else:
        what = "A fixed value is written in the code for `" + label + "` on line "
    return (
        what + str(line) + ". "
        "Anyone who can read the code, including everyone who can see the repository, can read it, "
        "and a secret that was ever pushed to GitHub should be treated as leaked. "
        "Read it from the environment instead (for example `os.environ[\"NAME\"]`) and replace the value "
        "that is already in the code. SecureFlow does not show the value. "
        "This was found by reading the code and has not been tested live."
    )


def make_finding(file_path, label, line, why):
    """One finding in the format of docs/04-findings.schema.json."""
    return {
        # The name, not the url_path, tells two secrets in one file apart.
        "finding_match_key": match_key(label, "hardcoded_secret", file_path),
        "problem_class": "exposed_secret",
        "problem_type": "hardcoded_secret",
        "severity": "High",
        "finding_status": "unconfirmed",
        "url_path": "",  # a secret belongs to no route
        "file_path": file_path,
        "line_number": line,
        "explanation": explanation(label, line, why),
    }


def hardcoded_secret_findings(files):
    """The findings of this rule. `files` is the result of collect_files(trees)."""
    findings = []
    for file_path in sorted(files):
        for label, name, value, line in assignments(files[file_path].tree):
            why = reason(name, value)
            if why:
                findings.append(make_finding(file_path, label, line, why))
    return findings
