"""The hardcoded_secret rule (exposed secrets).

fixtures/secrets_app has one assignment per case; the comment above each says
whether it should be flagged and why. A few more cases are written to a
temporary folder below.
"""

import json
import re

import pytest

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

RESULT = run_engine(FIXTURES / "secrets_app")
SECRETS = [f for f in RESULT["findings"] if f["problem_type"] == "hardcoded_secret"]


def flagged_names(findings):
    """The name in backticks in each explanation, e.g. API_KEY or app.secret_key."""
    return sorted(re.search(r"`([^`]+)`", f["explanation"]).group(1) for f in findings)


def secret_findings(tmp_path, code, file_name="app.py"):
    """Write `code` to a temporary folder, scan it, return the hardcoded_secret findings."""
    target = tmp_path / file_name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(code, encoding="utf-8")
    return [f for f in run_engine(tmp_path)["findings"] if f["problem_type"] == "hardcoded_secret"]


# ---------------------------------------------------------------------------
# The fixture app
# ---------------------------------------------------------------------------

def test_the_fixture_flags_exactly_the_seven_secrets_written_in_the_code():
    assert flagged_names(SECRETS) == sorted([
        "app.secret_key",
        "app.config['SECRET_KEY']",
        "API_KEY",
        "DB_PASSWORD",
        "service_id",
        "JWT_SECRET",
        "JWT_SECRET_KEY",
    ])


def test_nothing_else_in_the_fixture_is_flagged():
    assert len(RESULT["findings"]) == len(SECRETS) == 7


def test_the_aws_key_is_flagged_even_though_its_name_says_nothing():
    aws = [f for f in SECRETS if "AWS access key" in f["explanation"]]
    assert len(aws) == 1 and "`service_id`" in aws[0]["explanation"]


def test_the_finding_fields():
    for finding in SECRETS:
        assert finding["problem_class"] == "exposed_secret"
        assert finding["severity"] == "High"
        assert finding["finding_status"] == "unconfirmed"
        assert finding["url_path"] == ""
        assert finding["file_path"] == "app.py"
        assert finding["line_number"] >= 1
        assert "not been tested live" in finding["explanation"]


def test_each_finding_points_at_the_line_that_holds_the_secret():
    lines = (FIXTURES / "secrets_app" / "app.py").read_text(encoding="utf-8").splitlines()
    for finding in SECRETS:
        name = re.search(r"`([^`]+)`", finding["explanation"]).group(1)
        # The label is written with single quotes by Python; the source uses double quotes.
        assert name.replace("'", '"') in lines[finding["line_number"] - 1]


def test_match_keys_are_different_and_do_not_change_between_scans():
    keys = [f["finding_match_key"] for f in SECRETS]
    assert len(set(keys)) == len(keys)
    again = [f["finding_match_key"] for f in run_engine(FIXTURES / "secrets_app")["findings"]]
    assert sorted(keys) == sorted(again)


def test_the_result_is_valid_for_the_schema():
    assert schema_errors(RESULT, load_schema()) == []


def test_the_secret_value_never_appears_in_the_result():
    source = (FIXTURES / "secrets_app" / "app.py").read_text(encoding="utf-8")
    fake_values = re.findall(r'"(fake-[a-z0-9-]+|AKIA[0-9A-Z]{16})"', source)
    assert len(fake_values) >= 7
    everything = json.dumps(RESULT)
    for value in fake_values:
        assert value not in everything


def test_a_new_secret_value_never_appears_in_the_result_either(tmp_path):
    result_text = json.dumps(run_engine_for(tmp_path, 'SECRET_KEY = "zq9-very-distinct-value-4471"\n'))
    assert "zq9-very-distinct-value-4471" not in result_text
    assert "SECRET_KEY" in result_text


def run_engine_for(tmp_path, code):
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    return run_engine(tmp_path)


# ---------------------------------------------------------------------------
# More cases
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code", [
    'SECRET_KEY = "real-looking-value-91ac"\n',
    'password = "hunter2hunter2"\n',
    'access_token = "tok_abc123def456"\n',
    'API_KEY: str = "abc123def456ghi"\n',                   # with a type annotation
    'dbPassword = "abc123def456"\n',                         # camelCase name
    'PRIVATE_KEY = "abc123def456"\n',                        # key together with private
    'STRIPE_SECRET = "abc123def456"\n',
    'app.config.update(SECRET_KEY="abc123def456")\n',
    'import os\nos.environ["API_TOKEN"] = "abc123def456"\n',
    'class Config:\n    SECRET_KEY = "abc123def456"\n',
    'other = "AKIAABCDEFGHIJKLMNOP"\n',                      # the value alone is enough
    'a = b = None\nSECRET = TOKEN = "abc123def456"\n',       # two names, one value: two findings
])
def test_these_are_flagged(tmp_path, code):
    assert secret_findings(tmp_path, "from flask import Flask\napp = Flask(__name__)\n" + code) != []


@pytest.mark.parametrize("code", [
    'SECRET_KEY = ""\n',                                     # empty
    'SECRET_KEY = "   "\n',                                  # blank
    'SECRET_KEY = "changeme"\n',                             # placeholders
    'SECRET_KEY = "CHANGE-ME"\n',
    'SECRET_KEY = "dev"\n',
    'SECRET_KEY = "your-secret-key-here"\n',
    'SECRET_KEY = "<put the key here>"\n',
    'SECRET_KEY = "${SECRET_KEY}"\n',
    'SECRET_KEY = "xxxxxxxx"\n',
    'import os\nSECRET_KEY = os.environ["SECRET_KEY"]\n',    # from the environment
    'import os\nSECRET_KEY = os.getenv("SECRET_KEY", "dev")\n',
    'SECRET_KEY = "a" + "b"\n',                              # not a plain string (known limit)
    'SECRET_KEY = f"abc{1}"\n',
    'SECRET_KEY = 12345\n',
    'USER_NAME = "abc123def456"\n',                          # name says nothing
    'CACHE_KEY = "users:list"\n',                            # "key" alone
    'PASSWORD_FIELD = "password"\n',                         # label endings
    'TOKEN_URL = "/auth/token"\n',
    'RESET_TOKEN_TTL = "3600"\n',
    'PASSWORD_HINT = "At least eight characters"\n',         # has spaces
    'data = {}\ndata["password"] = "abc123def456"\n',        # an ordinary dictionary
    'user.password = "abc123def456"\n',                      # not app, config or settings
    'AKIA_PREFIX = "AKIA"\n',                                # not a full key
    'other = "AKIAABCDEFGHIJKLMNO"\n',                       # one character short
])
def test_these_are_not_flagged(tmp_path, code):
    assert secret_findings(tmp_path, "from flask import Flask\napp = Flask(__name__)\n" + code) == []


def test_two_names_with_one_value_make_two_findings(tmp_path):
    findings = secret_findings(tmp_path, 'SECRET = TOKEN = "abc123def456"\n')
    assert flagged_names(findings) == ["SECRET", "TOKEN"]


def test_the_same_name_in_two_files_gets_two_match_keys(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "settings.py").write_text('API_KEY = "abc123def456"\n', encoding="utf-8")
    findings = secret_findings(tmp_path, 'API_KEY = "abc123def456"\n')
    assert sorted(f["file_path"] for f in findings) == ["app.py", "pkg/settings.py"]
    assert len({f["finding_match_key"] for f in findings}) == 2


def test_a_secret_in_a_file_without_routes_is_still_found(tmp_path):
    findings = secret_findings(tmp_path, 'DB_PASSWORD = "abc123def456"\n', file_name="config.py")
    assert [f["file_path"] for f in findings] == ["config.py"]
