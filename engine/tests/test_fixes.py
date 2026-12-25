"""Fix suggestions (secureflow/fixes.py, docs/20-fix-suggestions.md).

Each fix is checked the same way: apply it to a copy of the app, check the
file still parses, scan again and check the finding is gone while every
other finding stays.
"""

import ast
import json
import shutil
from collections import Counter
import subprocess
import sys
from pathlib import Path

import pytest

ENGINE = Path(__file__).parent.parent
sys.path.insert(0, str(ENGINE))
import main  # noqa: E402  (main.py is not in a package)
from secureflow import fixes  # noqa: E402
from secureflow.fixes import apply_edits  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
CORPUS = ENGINE.parent / "corpus"


def main_suggest(folder, file_path, line, problem_type):
    """What `main.py --suggest-fix` prints, without starting a new Python."""
    folder = str(folder)
    return fixes.suggest_fix(folder, main.analyse(folder), file_path, line, problem_type)


def key(finding):
    return (finding["problem_type"], finding["url_path"], finding["file_path"])


def apply_fix(folder, suggestion):
    """Write the fix's edits into the files of `folder` (a temporary copy)."""
    by_file = {}
    for change in suggestion["edits"]:
        by_file.setdefault(change["file_path"], []).append(change)
    for file_path, edits in by_file.items():
        path = Path(folder) / file_path
        old_text = path.read_text(encoding="utf-8") if path.exists() else ""  # a fix may create .gitignore
        new_text = apply_edits(old_text, edits)
        if file_path.endswith(".py"):
            ast.parse(new_text)  # the fixed file must still be valid Python
        path.write_text(new_text, encoding="utf-8")


def check_fix_removes_only_that_finding(folder, finding):
    """Apply the finding's fix and scan again. The finding must be gone and
    every other finding must still be there.

    A fix may let a later rule look at the route for the first time: once a
    route has a login check, the ownership rule checks it too (app_04_blog
    /post/delete). Such a new finding is allowed, but only on the same route.
    """
    before = Counter(map(key, main.analyse(str(folder)).findings))
    suggestion = main_suggest(folder, finding["file_path"], finding["line_number"], finding["problem_type"])
    assert suggestion["status"] == "fix_available", suggestion["reason"]
    apply_fix(folder, suggestion)
    after = Counter(map(key, main.analyse(str(folder)).findings))
    # Counted, because findings with no route (secrets) can share a key.
    expected = before - Counter([key(finding)])
    assert after[key(finding)] == expected[key(finding)]
    assert not expected - after, "another finding disappeared"
    for new in (after - expected):
        assert new[1:] == key(finding)[1:], "the fix caused a new finding elsewhere: " + str(new)
    return suggestion


@pytest.fixture
def login_app(tmp_path):
    folder = tmp_path / "fix_login_app"
    shutil.copytree(FIXTURES / "fix_login_app", folder)
    return folder


def finding_at(folder, url_path, problem_type="missing_login"):
    for finding in main.analyse(str(folder)).findings:
        if finding["url_path"] == url_path and finding["problem_type"] == problem_type:
            return finding
    raise AssertionError("no finding for " + url_path)


# --- missing_login -----------------------------------------------------------

def test_login_fix_adds_the_decorator_the_project_uses(login_app):
    finding = finding_at(login_app, "/orders")
    suggestion = check_fix_removes_only_that_finding(login_app, finding)
    assert suggestion["title"] == "Add @login_required to this route"
    text = (login_app / "app.py").read_text()
    assert '@app.route("/orders", methods=["GET", "POST"])\n@login_required\ndef orders():' in text
    # Lines around the change keep their comments (FIX-4).
    assert '    return "orders"  # this comment must survive the fix' in text


def test_login_fix_moves_a_misplaced_decorator_below_the_route(login_app):
    finding = finding_at(login_app, "/settings")
    suggestion = check_fix_removes_only_that_finding(login_app, finding)
    assert suggestion["title"] == "Move @login_required below the route decorator"
    text = (login_app / "app.py").read_text()
    assert '@app.route("/settings")\n@login_required\ndef settings():' in text
    assert text.count("\n@login_required\n") == 2  # /account and /settings: moved, not copied


def test_login_fix_copies_the_import_into_another_file(login_app):
    finding = finding_at(login_app, "/reports/monthly")
    check_fix_removes_only_that_finding(login_app, finding)
    text = (login_app / "reports.py").read_text()
    assert "from flask_login import login_required\n" in text
    assert '@bp.route("/monthly")\n@login_required\ndef monthly():' in text


def test_add_url_rule_route_gets_advice_only(login_app):
    finding = finding_at(login_app, "/export")
    suggestion = main_suggest(login_app, "app.py", finding["line_number"], "missing_login")
    assert suggestion["status"] == "no_automatic_fix"
    assert "add_url_rule" in suggestion["reason"]
    assert suggestion["edits"] == []
    assert suggestion["advice"]  # plain advice is always given (FIX-8)


def test_project_without_a_login_decorator_gets_no_guess(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.route('/orders')\n"
        "def orders():\n"
        "    return request.args.get('id', '')\n"
    )
    suggestion = main_suggest(tmp_path, "app.py", 4, "missing_login")
    assert suggestion["status"] == "no_automatic_fix"
    assert "does not guess" in suggestion["reason"]


def test_a_finding_that_is_gone_is_reported(login_app):
    suggestion = main_suggest(login_app, "app.py", 1, "missing_login")
    assert suggestion["status"] == "finding_not_found"


@pytest.mark.parametrize("app", sorted(path.name for path in CORPUS.glob("app_*")))
def test_every_missing_login_fix_in_the_corpus_works(tmp_path, app):
    """On a fresh copy for each finding, so one fix never hides another."""
    findings = [f for f in main.analyse(str(CORPUS / app)).findings if f["problem_type"] == "missing_login"]
    for number, finding in enumerate(findings):
        folder = tmp_path / str(number)
        shutil.copytree(CORPUS / app, folder, ignore=shutil.ignore_patterns(".secureflow"))
        check_fix_removes_only_that_finding(folder, finding)


# --- the command line --------------------------------------------------------

def test_suggest_fix_command_prints_json(login_app):
    completed = subprocess.run(
        [sys.executable, str(ENGINE / "main.py"), "--suggest-fix", str(login_app), "app.py", "15", "missing_login"],
        capture_output=True, text=True, check=True,
    )
    suggestion = json.loads(completed.stdout)
    assert suggestion["status"] == "fix_available"
    assert suggestion["edits"] == [{"file_path": "app.py", "line": 16, "remove": 0, "insert": ["@login_required"]}]
    # Suggesting never changes the file.
    assert (login_app / "app.py").read_text() == (FIXTURES / "fix_login_app" / "app.py").read_text()



# --- sql_injection -----------------------------------------------------------

def copy_fixture(tmp_path, name):
    folder = tmp_path / name
    shutil.copytree(FIXTURES / name, folder)
    return folder


def sql_finding(folder, url_path):
    return finding_at(folder, url_path, "sql_injection")


@pytest.mark.parametrize("url_path", [
    "/search/concat", "/search/fstring", "/search/percent", "/search/format", "/store/<store_name>",
    "/api/find", "/search/spread", "/search/strip", "/search/header", "/search/cookie", "/upload/name",
])
def test_every_flagged_query_in_the_sqli_fixture_is_fixed(tmp_path, url_path):
    folder = copy_fixture(tmp_path, "sqli_app")
    check_fix_removes_only_that_finding(folder, sql_finding(folder, url_path))


def test_sql_fix_removes_the_quotes_and_passes_the_value_apart(tmp_path):
    folder = copy_fixture(tmp_path, "sqli_app")
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/search/fstring"))
    assert 'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))' in (folder / "app.py").read_text()


def test_sql_fix_rewrites_the_line_that_builds_the_query_too(tmp_path):
    folder = copy_fixture(tmp_path, "sqli_app")
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/search/concat"))
    text = (folder / "app.py").read_text()
    assert '    sql = "SELECT * FROM users WHERE name = ?"\n' in text
    assert "    cursor.execute(sql, (name,))\n" in text


def test_sql_fix_handles_two_values_and_a_call_over_several_lines(tmp_path):
    folder = copy_fixture(tmp_path, "fix_sqli_app")
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/orders"))
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/notes"))
    text = (folder / "app.py").read_text()
    assert 'execute("SELECT * FROM orders WHERE user_id = ? AND status = ?", (uid, status))' in text
    assert 'rows = db().execute("SELECT * FROM notes WHERE title = ?", (title,)).fetchall()\n' in text


@pytest.mark.parametrize("url_path, reason", [
    ("/table", "table or column name"),
    ("/like", "inside a quoted SQL text"),
    ("/twice", "more than one place"),
])
def test_sql_fix_refuses_when_a_rewrite_could_be_wrong(url_path, reason):
    folder = FIXTURES / "fix_sqli_app"
    finding = sql_finding(folder, url_path)
    suggestion = main_suggest(folder, "app.py", finding["line_number"], "sql_injection")
    assert suggestion["status"] == "no_automatic_fix"
    assert reason in suggestion["reason"]


def test_sql_fix_uses_percent_s_for_psycopg2(tmp_path):
    folder = copy_fixture(tmp_path, "fix_sqli_pg")
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/search"))
    assert 'cursor.execute("SELECT * FROM posts WHERE title = %s", (q,))' in (folder / "app.py").read_text()


def test_sql_fix_does_not_guess_the_database_library(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\n"
        "from mydb import connection\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.route('/s')\n"
        "def s():\n"
        "    q = request.args.get('q')\n"
        "    connection.execute(\"SELECT * FROM t WHERE a = '\" + q + \"'\")\n"
        "    return 'ok'\n"
    )
    suggestion = main_suggest(tmp_path, "app.py", 8, "sql_injection")
    assert suggestion["status"] == "no_automatic_fix"
    assert "does not guess" in suggestion["reason"]


def test_the_corpus_sql_injection_is_fixed(tmp_path):
    folder = tmp_path / "app_04_blog"
    shutil.copytree(CORPUS / "app_04_blog", folder, ignore=shutil.ignore_patterns(".secureflow"))
    check_fix_removes_only_that_finding(folder, sql_finding(folder, "/search"))


# --- command_injection -------------------------------------------------------

def cmd_finding(folder, url_path):
    return finding_at(folder, url_path, "command_injection")


@pytest.mark.parametrize("url_path, expected", [
    ("/ping/system", 'subprocess.run(["ping", "-c", "1", host])'),
    ("/check/shell_run", 'subprocess.run(["host", target])'),
    ("/check/shell_popen", 'subprocess.Popen(["echo", target])'),
    ("/check/shell_output", 'out = subprocess.check_output(["ls", arg])'),
    ("/tools/<tool_name>", 'subprocess.run(["which", tool_name])'),
])
def test_flagged_commands_in_the_cmdi_fixture_are_fixed(tmp_path, url_path, expected):
    folder = copy_fixture(tmp_path, "cmdi_app")
    check_fix_removes_only_that_finding(folder, cmd_finding(folder, url_path))
    text = (folder / "app.py").read_text()
    assert expected in text
    assert "shell=True" not in text.split(expected)[1].split("\n")[0]


def test_os_system_fix_adds_import_subprocess(tmp_path):
    folder = copy_fixture(tmp_path, "fix_cmdi_app")
    suggestion = check_fix_removes_only_that_finding(folder, cmd_finding(folder, "/ping"))
    assert suggestion["edits"][0]["insert"] == ["import subprocess"]
    text = (folder / "app.py").read_text()
    assert "from flask import Flask, request\nimport subprocess\n" in text
    assert '    subprocess.run(["ping", "-c", "1", host])\n' in text


@pytest.mark.parametrize("folder_name, url_path, reason", [
    ("fix_cmdi_app", "/ping-code", "result of os.system is used"),
    ("fix_cmdi_app", "/grep", "shell features"),
    ("fix_cmdi_app", "/dig", "glued to other text"),
    ("fix_cmdi_app", "/run", "chooses the program itself"),
    ("cmdi_app", "/lookup/popen", "os.popen"),
])
def test_command_fix_refuses_when_a_rewrite_could_change_the_command(folder_name, url_path, reason):
    folder = FIXTURES / folder_name
    finding = cmd_finding(folder, url_path)
    suggestion = main_suggest(folder, "app.py", finding["line_number"], "command_injection")
    assert suggestion["status"] == "no_automatic_fix"
    assert reason in suggestion["reason"]


def test_the_corpus_command_injection_is_fixed(tmp_path):
    folder = tmp_path / "app_01_ecommerce"
    shutil.copytree(CORPUS / "app_01_ecommerce", folder, ignore=shutil.ignore_patterns(".secureflow"))
    check_fix_removes_only_that_finding(folder, cmd_finding(folder, "/ping"))


# --- path_traversal ----------------------------------------------------------

def path_finding(folder, url_path):
    return finding_at(folder, url_path, "path_traversal")


@pytest.mark.parametrize("url_path, expected", [
    ("/read/open", 'filename = secure_filename(request.args.get("file", "readme.txt"))'),
    ("/download/send", 'name = secure_filename(request.args.get("name", "report.pdf"))'),
    ("/delete/remove", 'target = secure_filename(request.form.get("target", ""))'),
    ("/read/joined", 'full_path = os.path.join("/var/data", secure_filename(name))'),
])
def test_flagged_paths_in_the_path_fixture_are_fixed(tmp_path, url_path, expected):
    folder = copy_fixture(tmp_path, "path_app")
    suggestion = check_fix_removes_only_that_finding(folder, path_finding(folder, url_path))
    assert len(suggestion["edits"]) == 1  # secure_filename is imported already
    assert expected in (folder / "app.py").read_text()


def test_path_fix_wraps_only_the_visitor_part_and_adds_the_import(tmp_path):
    folder = copy_fixture(tmp_path, "fix_path_app")
    check_fix_removes_only_that_finding(folder, path_finding(folder, "/report"))
    text = (folder / "app.py").read_text()
    assert "from flask import Flask, request, send_file\nfrom werkzeug.utils import secure_filename\n" in text
    assert 'send_file(os.path.join(BASE, secure_filename(request.args.get("name", ""))))' in text


def test_path_fix_handles_an_f_string(tmp_path):
    folder = copy_fixture(tmp_path, "fix_path_app")
    check_fix_removes_only_that_finding(folder, path_finding(folder, "/invoice"))
    assert 'open(f"/srv/invoices/{secure_filename(number)}.pdf", "rb")' in (folder / "app.py").read_text()


@pytest.mark.parametrize("folder_name, url_path, reason", [
    ("path_app", "/files/<path:subpath>", "sub-folders"),
    ("fix_path_app", "/log", "more than one place"),
])
def test_path_fix_refuses_when_a_rewrite_could_be_wrong(folder_name, url_path, reason):
    folder = FIXTURES / folder_name
    finding = path_finding(folder, url_path)
    suggestion = main_suggest(folder, "app.py", finding["line_number"], "path_traversal")
    assert suggestion["status"] == "no_automatic_fix"
    assert reason in suggestion["reason"]


def test_the_corpus_path_traversal_is_fixed(tmp_path):
    folder = tmp_path / "app_03_idor"
    shutil.copytree(CORPUS / "app_03_idor", folder, ignore=shutil.ignore_patterns(".secureflow"))
    check_fix_removes_only_that_finding(folder, path_finding(folder, "/download"))


# --- template_injection ------------------------------------------------------

def ssti_finding(folder, url_path):
    return finding_at(folder, url_path, "template_injection")


@pytest.mark.parametrize("url_path, expected", [
    ("/greet/concat", 'render_template_string("<h1>Hello {{ name }}</h1>", name=name)'),
    ("/greet/fstring", 'render_template_string("<p>{{ bio }}</p>", bio=bio)'),
])
def test_flagged_templates_in_the_ssti_fixture_are_fixed(tmp_path, url_path, expected):
    folder = copy_fixture(tmp_path, "ssti_app")
    check_fix_removes_only_that_finding(folder, ssti_finding(folder, url_path))
    assert expected in (folder / "app.py").read_text()


def test_template_fix_names_a_request_read_value_and_keeps_keywords(tmp_path):
    folder = copy_fixture(tmp_path, "fix_ssti_app")
    check_fix_removes_only_that_finding(folder, ssti_finding(folder, "/hello"))
    assert ('render_template_string("<h1>{{ title }}</h1><p>Hi {{ value }}</p>", title="Welcome", '
            'value=request.args.get("name", ""))') in (folder / "app.py").read_text()


def test_template_fix_follows_the_variable_and_reuses_a_repeated_value(tmp_path):
    folder = copy_fixture(tmp_path, "fix_ssti_app")
    check_fix_removes_only_that_finding(folder, ssti_finding(folder, "/echo"))
    text = (folder / "app.py").read_text()
    assert '    page = "<p>{{ word }}, {{ word }}!</p>"\n' in text
    assert "    return render_template_string(page, word=word)\n" in text


@pytest.mark.parametrize("folder_name, url_path, reason", [
    ("fix_ssti_app", "/calc", "inside a {{ }}"),
    ("ssti_app", "/preview/jinja_template", "Template(...)"),
    ("ssti_app", "/banner/<text>", "from_string(...)"),
])
def test_template_fix_refuses_when_a_rewrite_could_be_wrong(folder_name, url_path, reason):
    folder = FIXTURES / folder_name
    finding = ssti_finding(folder, url_path)
    suggestion = main_suggest(folder, "app.py", finding["line_number"], "template_injection")
    assert suggestion["status"] == "no_automatic_fix"
    assert reason in suggestion["reason"]


def test_the_corpus_template_injection_is_fixed(tmp_path):
    folder = tmp_path / "app_02_admin_cms"
    shutil.copytree(CORPUS / "app_02_admin_cms", folder, ignore=shutil.ignore_patterns(".secureflow"))
    check_fix_removes_only_that_finding(folder, ssti_finding(folder, "/greet"))


# --- hardcoded_secret --------------------------------------------------------

def secret_findings(folder):
    return [f for f in main.analyse(str(folder)).findings if f["problem_type"] == "hardcoded_secret"]


def test_every_secret_in_the_secrets_fixture_is_fixed(tmp_path):
    findings = secret_findings(FIXTURES / "secrets_app")
    assert len(findings) == 7
    for number, finding in enumerate(findings):
        folder = tmp_path / str(number)
        shutil.copytree(FIXTURES / "secrets_app", folder)
        check_fix_removes_only_that_finding(folder, finding)


@pytest.mark.parametrize("line, expected", [
    (19, 'app.secret_key = os.environ["SECRET_KEY"]'),
    (22, 'app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]'),
    (32, 'service_id = os.environ["SERVICE_ID"]'),  # an AWS-looking key: the name comes from the variable
    (39, 'app.config.update(JWT_SECRET_KEY=os.environ["JWT_SECRET_KEY"])'),
])
def test_secret_fix_names_the_environment_variable_after_the_setting(line, expected):
    suggestion = main_suggest(FIXTURES / "secrets_app", "app.py", line, "hardcoded_secret")
    assert suggestion["edits"][-1]["insert"] == [expected]


def test_secret_fix_never_shows_the_secret():
    from secureflow import secrets
    tree = ast.parse((FIXTURES / "secrets_app" / "app.py").read_text())
    values = {line: value for _label, _name, value, line in secrets.assignments(tree)}
    for finding in secret_findings(FIXTURES / "secrets_app"):
        suggestion = main_suggest(FIXTURES / "secrets_app", "app.py", finding["line_number"], "hardcoded_secret")
        whole = json.dumps(suggestion)
        assert values[finding["line_number"]] not in whole


@pytest.mark.parametrize("app", sorted(path.name for path in CORPUS.glob("app_*")))
def test_every_corpus_secret_is_fixed(tmp_path, app):
    folder = tmp_path / app
    shutil.copytree(CORPUS / app, folder, ignore=shutil.ignore_patterns(".secureflow"))
    (finding,) = secret_findings(folder)
    suggestion = check_fix_removes_only_that_finding(folder, finding)
    text = (folder / "app.py").read_text()
    assert 'app.secret_key = os.environ["SECRET_KEY"]' in text
    assert text.count("\nimport os\n") + text.startswith("import os\n") == 1  # added once, or already there
    assert len(suggestion["edits"]) in (1, 2)


def test_setting_os_environ_in_the_code_gets_advice_only(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\n"
        "os.environ['STRIPE_API_KEY'] = 'sk_live_51HxQe2abcdefghijk'\n"
    )
    (finding,) = secret_findings(tmp_path)
    suggestion = main_suggest(tmp_path, "app.py", finding["line_number"], "hardcoded_secret")
    assert suggestion["status"] == "no_automatic_fix"
    assert "Delete it" in suggestion["reason"]


# --- env_file_not_ignored ----------------------------------------------------

def env_finding(folder):
    (finding,) = [f for f in main.analyse(str(folder)).findings if f["problem_type"] == "env_file_not_ignored"]
    return finding


def test_env_fix_creates_a_gitignore_when_there_is_none(tmp_path):
    folder = copy_fixture(tmp_path, "env_missing")
    suggestion = check_fix_removes_only_that_finding(folder, env_finding(folder))
    assert suggestion["title"] == "Create .gitignore with .env in it"
    assert (folder / ".gitignore").read_text() == ".env\n"


def test_env_fix_adds_a_last_line_that_beats_an_earlier_exclamation_line(tmp_path):
    folder = copy_fixture(tmp_path, "env_negated")
    suggestion = check_fix_removes_only_that_finding(folder, env_finding(folder))
    assert suggestion["title"] == "Add .env to .gitignore"
    assert (folder / ".gitignore").read_text().endswith(".env*\n!.env\n.env\n")


def test_env_fix_for_a_file_in_a_sub_folder(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / ".gitignore").write_text("__pycache__/")  # no newline at the end
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / ".env").write_text("DEBUG=1\n")
    check_fix_removes_only_that_finding(tmp_path, env_finding(tmp_path))
    assert (tmp_path / ".gitignore").read_text() == "__pycache__/\nconfig/.env"


def test_env_fix_refuses_when_a_nested_gitignore_takes_the_file_back(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / ".env").write_text("DEBUG=1\n")
    (tmp_path / "config" / ".gitignore").write_text("!.env\n")
    suggestion = main_suggest(tmp_path, "config/.env", 1, "env_file_not_ignored")
    assert suggestion["status"] == "no_automatic_fix"
    assert "sub-folder" in suggestion["reason"]


def test_the_corpus_env_file_is_fixed(tmp_path):
    folder = tmp_path / "app_01_ecommerce"
    shutil.copytree(CORPUS / "app_01_ecommerce", folder, ignore=shutil.ignore_patterns(".secureflow"))
    check_fix_removes_only_that_finding(folder, env_finding(folder))
    assert (folder / ".gitignore").read_text() == ".env\n"


# --- missing_role_check and missing_ownership_check --------------------------

@pytest.mark.parametrize("url_path", ["/admin/settings", "/panel", "/admin/stats", "/tools/cleanup"])
def test_role_fix_copies_the_role_decorator_the_project_uses(tmp_path, url_path):
    folder = copy_fixture(tmp_path, "role_app")
    suggestion = check_fix_removes_only_that_finding(folder, finding_at(folder, url_path, "missing_role_check"))
    assert suggestion["edits"][-1]["insert"] == ["@admin_only"]


def test_role_fix_moves_a_misplaced_role_decorator(tmp_path):
    folder = copy_fixture(tmp_path, "role_app")
    suggestion = check_fix_removes_only_that_finding(folder, finding_at(folder, "/admin/purge", "missing_role_check"))
    assert suggestion["title"] == "Move @admin_only below the route decorator"
    assert '@app.route("/admin/purge")\n@login_required\n@admin_only\ndef admin_purge():' in (folder / "app.py").read_text()


def test_role_fix_does_not_guess_when_the_project_has_no_role_decorator():
    finding = finding_at(CORPUS / "app_02_admin_cms", "/admin/dashboard", "missing_role_check")
    suggestion = main_suggest(CORPUS / "app_02_admin_cms", "app.py", finding["line_number"], "missing_role_check")
    assert suggestion["status"] == "no_automatic_fix"
    assert "does not guess" in suggestion["reason"]
    assert suggestion["advice"]


def test_ownership_check_gets_advice_only():
    finding = finding_at(CORPUS / "app_03_idor", "/user/profile", "missing_ownership_check")
    suggestion = main_suggest(CORPUS / "app_03_idor", "app.py", finding["line_number"], "missing_ownership_check")
    assert suggestion["status"] == "no_automatic_fix"
    assert suggestion["edits"] == []
    assert "user_id" in suggestion["advice"]
