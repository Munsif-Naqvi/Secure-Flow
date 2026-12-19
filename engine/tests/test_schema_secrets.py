"""Step 8 check: the results format accepts the two exposed-secret types.

The secrets rules are not written yet, so this builds a finding by hand and
checks it against docs/04-findings.schema.json.
"""

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine


def result_with(finding):
    """A real scan result of a tiny fixture app, plus one hand-made finding."""
    result = run_engine(FIXTURES / "hello_app")
    result["findings"].append(finding)
    return result


def secret_finding(problem_type, file_path, line_number):
    return {
        "finding_match_key": "0123456789ab",
        "problem_class": "exposed_secret",
        "problem_type": problem_type,
        "severity": "High",
        "finding_status": "unconfirmed",
        "url_path": "",  # exposed secrets belong to no route
        "file_path": file_path,
        "line_number": line_number,
        "explanation": "Fixed value assigned to SECRET_KEY.",
    }


def test_hardcoded_secret_is_valid_with_an_empty_url_path():
    result = result_with(secret_finding("hardcoded_secret", "app.py", 7))
    assert schema_errors(result, load_schema()) == []


def test_env_file_not_ignored_is_valid_with_line_one():
    result = result_with(secret_finding("env_file_not_ignored", ".env", 1))
    assert schema_errors(result, load_schema()) == []


def test_an_unknown_problem_class_is_still_rejected():
    finding = secret_finding("hardcoded_secret", "app.py", 7)
    finding["problem_class"] = "made_up_class"
    assert schema_errors(result_with(finding), load_schema()) != []
