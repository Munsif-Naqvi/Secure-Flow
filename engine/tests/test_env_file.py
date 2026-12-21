"""The env_file_not_ignored rule (exposed secrets).

Two sample folders are committed: fixtures/env_missing (a .env and no
.gitignore) and fixtures/env_negated (a .env that a `!` line puts back).
Git itself would refuse to commit a .env that a .gitignore ignores, so every
"not flagged" case is written to a temporary folder below.
"""

import json
import re

import pytest

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

FAKE_SECRET = "fake-env-secret-31c9a7d2"


def env_findings(folder):
    return [f for f in run_engine(folder)["findings"] if f["problem_type"] == "env_file_not_ignored"]


def make_project(tmp_path, files):
    """Write {relative path: text} into tmp_path and return it."""
    for relative, text in files.items():
        target = tmp_path / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
    return tmp_path


REAL_ENV = "SECRET_KEY=zq9-real-looking-value-4471\n"


# ---------------------------------------------------------------------------
# The two committed fixtures
# ---------------------------------------------------------------------------

def test_env_without_gitignore_is_flagged():
    findings = env_findings(FIXTURES / "env_missing")
    assert len(findings) == 1
    finding = findings[0]
    assert (finding["file_path"], finding["line_number"], finding["url_path"]) == (".env", 1, "")
    assert finding["problem_class"] == "exposed_secret"
    assert finding["finding_status"] == "unconfirmed"
    assert "There is no .gitignore file" in finding["explanation"]


def test_a_bang_line_that_puts_the_file_back_is_flagged_and_explained():
    findings = env_findings(FIXTURES / "env_negated")
    assert len(findings) == 1
    explanation = findings[0]["explanation"]
    assert "`!.env`" in explanation and "line 3 of .gitignore" in explanation
    assert "Remove that `!` line" in explanation


def test_the_results_are_valid_for_the_schema():
    for name in ("env_missing", "env_negated"):
        assert schema_errors(run_engine(FIXTURES / name), load_schema()) == []


def test_the_secret_value_never_appears_in_the_result():
    for name in ("env_missing", "env_negated"):
        assert FAKE_SECRET not in json.dumps(run_engine(FIXTURES / name))


def test_a_new_secret_value_never_appears_either(tmp_path):
    make_project(tmp_path, {".env": REAL_ENV})
    text = json.dumps(run_engine(tmp_path))
    assert "zq9-real-looking-value-4471" not in text and "SECRET_KEY" not in text


# ---------------------------------------------------------------------------
# Not flagged: git would ignore the file
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("gitignore", [
    ".env\n",
    ".env*\n",
    "*.env\n",
    "/.env\n",
    "**/.env\n",
    ".env\r\n",                              # Windows line ends
    "\ufeff.env\n",                          # a byte order mark at the start
    "# secrets\n\n.env\n",                   # comments and blank lines
    ".env*\n!.env.example\n",                # a ! line that does not match .env
    ".e?v\n",                                # ? matches one character
    ".[e]nv\n",                              # a character class
])
def test_these_gitignore_files_ignore_the_env_file(tmp_path, gitignore):
    make_project(tmp_path, {".env": REAL_ENV, ".gitignore": gitignore})
    assert env_findings(tmp_path) == []


def test_env_production_matched_by_a_star_is_not_flagged(tmp_path):
    make_project(tmp_path, {".env.production": REAL_ENV, ".gitignore": ".env*\n"})
    assert env_findings(tmp_path) == []


# ---------------------------------------------------------------------------
# Flagged: git would not ignore the file
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("gitignore", [
    "",                                      # an empty .gitignore
    "__pycache__/\n*.pyc\n",                 # lines about other things
    "# .env\n",                              # commented out
    ".env/\n",                               # a trailing slash means a folder only
    "env\n",                                 # a different name
    ".envs\n",
    "/sub/.env\n",                           # a different place
])
def test_these_gitignore_files_do_not_cover_the_env_file(tmp_path, gitignore):
    make_project(tmp_path, {".env": REAL_ENV, ".gitignore": gitignore})
    findings = env_findings(tmp_path)
    assert len(findings) == 1
    assert "No line in .gitignore matches it" in findings[0]["explanation"]


def test_env_production_not_matched_by_a_plain_env_line_is_flagged(tmp_path):
    make_project(tmp_path, {".env.production": REAL_ENV, ".gitignore": ".env\n"})
    assert [f["file_path"] for f in env_findings(tmp_path)] == [".env.production"]


def test_the_last_matching_line_wins(tmp_path):
    ignored_again = make_project(tmp_path / "a", {".env": REAL_ENV, ".gitignore": ".env\n!.env\n.env\n"})
    assert env_findings(ignored_again) == []
    put_back = make_project(tmp_path / "b", {".env": REAL_ENV, ".gitignore": ".env\n!.env\n"})
    assert len(env_findings(put_back)) == 1


# ---------------------------------------------------------------------------
# Other .env file names, folders and nested .gitignore files
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults", ".ENV.EXAMPLE"])
def test_example_files_are_meant_to_be_committed(tmp_path, name):
    make_project(tmp_path, {name: REAL_ENV})
    assert env_findings(tmp_path) == []


@pytest.mark.parametrize("name", [".env.local", ".env.production", ".env.test", ".env.dev"])
def test_other_env_files_are_flagged(tmp_path, name):
    make_project(tmp_path, {name: REAL_ENV})
    assert [f["file_path"] for f in env_findings(tmp_path)] == [name]


def test_a_folder_named_env_is_not_a_file(tmp_path):
    make_project(tmp_path, {".env/pyvenv.cfg": "home = /usr/bin\n", "app.py": "x = 1\n"})
    assert env_findings(tmp_path) == []


def test_virtual_environment_folders_are_skipped(tmp_path):
    make_project(tmp_path, {"venv/.env": REAL_ENV, "node_modules/pkg/.env": REAL_ENV})
    assert env_findings(tmp_path) == []


def test_an_env_file_in_a_sub_folder_gets_its_relative_path(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV})
    assert [f["file_path"] for f in env_findings(tmp_path)] == ["config/.env"]


def test_a_top_gitignore_line_without_a_slash_covers_sub_folders(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV, ".gitignore": ".env\n"})
    assert env_findings(tmp_path) == []


def test_a_top_gitignore_line_with_a_leading_slash_covers_only_the_top(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV, ".env": REAL_ENV, ".gitignore": "/.env\n"})
    assert [f["file_path"] for f in env_findings(tmp_path)] == ["config/.env"]


@pytest.mark.parametrize("line", ["config/", "config/.env", "/config/*", "config/**", "**/config/.env"])
def test_lines_that_name_the_folder_or_the_path(tmp_path, line):
    make_project(tmp_path, {"config/.env": REAL_ENV, ".gitignore": line + "\n"})
    assert env_findings(tmp_path) == []


def test_a_gitignore_in_the_same_sub_folder_counts(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV, "config/.gitignore": ".env\n"})
    assert env_findings(tmp_path) == []


def test_a_gitignore_in_another_sub_folder_does_not_count(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV, "other/.gitignore": ".env\n"})
    assert len(env_findings(tmp_path)) == 1


def test_a_nested_gitignore_can_put_the_file_back(tmp_path):
    make_project(tmp_path, {"config/.env": REAL_ENV, ".gitignore": ".env\n", "config/.gitignore": "!.env\n"})
    findings = env_findings(tmp_path)
    assert len(findings) == 1 and "config/.gitignore" in findings[0]["explanation"]


# ---------------------------------------------------------------------------
# Severity, and more than one file
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("content, severity", [
    ("SECRET_KEY=zq9-real-looking-value-4471\n", "High"),
    ("export DB_PASSWORD='abc123def456'\n", "High"),
    ('API_KEY="abc123def456"  \n', "High"),
    ("TOKEN=abc123def456 # the token\n", "High"),
    ("OTHER=AKIAABCDEFGHIJKLMNOP\n", "High"),             # the value alone is enough
    ("# only a comment\n", "Medium"),
    ("", "Medium"),                                        # an empty file
    ("SECRET_KEY=\n", "Medium"),                           # empty value
    ("SECRET_KEY=changeme\n", "Medium"),                   # placeholder
    ("DEBUG=true\nPORT=5000\n", "Medium"),                 # nothing secret
    ("APP_NAME=My Shop\n", "Medium"),
])
def test_severity_depends_on_what_the_file_holds(tmp_path, content, severity):
    make_project(tmp_path, {".env": content})
    assert env_findings(tmp_path)[0]["severity"] == severity


def test_two_env_files_make_two_findings_with_different_keys(tmp_path):
    make_project(tmp_path, {".env": REAL_ENV, ".env.local": REAL_ENV})
    findings = env_findings(tmp_path)
    assert [f["file_path"] for f in findings] == [".env", ".env.local"]
    assert len({f["finding_match_key"] for f in findings}) == 2


def test_the_match_key_does_not_change_between_scans(tmp_path):
    make_project(tmp_path, {".env": REAL_ENV})
    assert env_findings(tmp_path)[0]["finding_match_key"] == env_findings(tmp_path)[0]["finding_match_key"]
    assert re.fullmatch(r"[0-9a-f]{12}", env_findings(tmp_path)[0]["finding_match_key"])


def test_a_project_with_no_env_file_has_no_finding(tmp_path):
    make_project(tmp_path, {"app.py": "x = 1\n", ".gitignore": "*.pyc\n"})
    assert env_findings(tmp_path) == []
