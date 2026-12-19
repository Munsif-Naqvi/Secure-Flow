"""The sql_injection rule (unsafe input).

fixtures/sqli_app has one route per case; the comment above each route says
whether it should be flagged and why. A few more cases are written to a
temporary folder below.
"""

from schema_check import load_schema, schema_errors
from test_main import FIXTURES, run_engine

RESULT = run_engine(FIXTURES / "sqli_app")
SQLI = {f["url_path"]: f for f in RESULT["findings"] if f["problem_type"] == "sql_injection"}


def sqli_findings(tmp_path, code):
    """Write `code` as app.py in a temporary folder, scan it, return the sql_injection findings."""
    (tmp_path / "app.py").write_text(code, encoding="utf-8")
    result = run_engine(tmp_path)
    return [f for f in result["findings"] if f["problem_type"] == "sql_injection"]


def sqli_paths(tmp_path, code):
    return sorted(f["url_path"] for f in sqli_findings(tmp_path, code))


# A small app around the code under test, so each case below stays short.
HEADER = '''
import sqlite3
from flask import Flask, request
app = Flask(__name__)
'''


def route(body, path="/x"):
    """One route called /x (or `path`) with the given body lines."""
    lines = "\n".join("    " + line for line in body.strip("\n").split("\n"))
    return HEADER + '\n@app.route("' + path + '")\ndef view():\n' + lines + "\n"


# --- the sample app -------------------------------------------------------

def test_exactly_the_unsafe_routes_are_flagged():
    assert sorted(SQLI) == [
        "/api/find",           # request.get_json()
        "/search/concat",      # string joining with +, through the `sql` variable
        "/search/cookie",      # request.cookies, f-string
        "/search/format",      # .format(), request.args["name"]
        "/search/fstring",     # f-string
        "/search/header",      # request.headers
        "/search/percent",     # % formatting, request.form
        "/search/spread",      # the value passes through other variables
        "/search/strip",       # .strip() does not clean
        "/store/<store_name>", # URL variable
        "/upload/name",        # request.files
    ]


def test_safe_queries_are_not_flagged():
    for path in ["/safe/param",          # value passed separately with ?
                 "/safe/placeholder",    # value passed separately with %s
                 "/safe/params_variable",  # the parameters are in a variable
                 "/safe/int",            # value converted with int()
                 "/safe/static_concat",  # SQL built from fixed pieces only
                 "/safe/fixed"]:         # no visitor value at all
        assert path not in SQLI, path


def test_finding_fields_and_line_of_the_query():
    finding = SQLI["/search/concat"]
    assert finding["problem_class"] == "unsafe_input"
    assert finding["severity"] == "High"
    assert finding["finding_status"] == "unconfirmed"
    assert finding["file_path"] == "app.py"
    assert finding["line_number"] == 34  # the cursor.execute(sql) line, not the line that builds the SQL
    assert "(name from the query string)" in finding["explanation"]
    assert "has not been tested live" in finding["explanation"]


def test_the_source_is_named_in_the_explanation():
    assert "(store_name in the URL path)" in SQLI["/store/<store_name>"]["explanation"]
    assert "(name from the form)" in SQLI["/search/percent"]["explanation"]
    assert "(title from the JSON body)" in SQLI["/api/find"]["explanation"]
    assert "(User-Agent from the request headers)" in SQLI["/search/header"]["explanation"]
    assert "(theme from the cookies)" in SQLI["/search/cookie"]["explanation"]
    assert "(doc from the uploaded files)" in SQLI["/upload/name"]["explanation"]


def test_each_finding_has_its_own_key_and_the_output_follows_the_schema():
    keys = [f["finding_match_key"] for f in SQLI.values()]
    assert len(set(keys)) == len(keys)
    assert schema_errors(RESULT, load_schema()) == []


# --- more cases, written to a temporary folder ----------------------------

def test_lower_and_other_string_methods_do_not_clean_a_value(tmp_path):
    code = route('''
name = request.args.get("name").lower().replace("a", "b")
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = '" + name + "'")
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_float_cleans_a_value_like_int(tmp_path):
    code = route('''
price = float(request.args.get("price"))
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE p < " + str(price))
''')
    assert sqli_paths(tmp_path, code) == []


def test_a_value_set_again_from_a_cleaned_one_is_clean_afterwards(tmp_path):
    code = route('''
user_id = request.args.get("id")
user_id = int(user_id)
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE id = " + str(user_id))
''')
    assert sqli_paths(tmp_path, code) == []


def test_a_query_before_the_cleaning_is_still_flagged(tmp_path):
    code = route('''
user_id = request.args.get("id")
cursor = sqlite3.connect("x.db").cursor()
cursor.execute("SELECT * FROM t WHERE id = " + user_id)
user_id = int(user_id)
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_cleaning_inside_an_if_is_not_trusted(tmp_path):
    # We cannot know that the `if` runs, so the value stays a suspect.
    code = route('''
user_id = request.args.get("id")
if request.args.get("strict"):
    user_id = int(user_id)
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE id = " + user_id)
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_sql_built_up_with_plus_equals(tmp_path):
    code = route('''
sql = "SELECT * FROM t WHERE 1 = 1"
sql += " AND name = '" + request.args.get("name") + "'"
sqlite3.connect("x.db").cursor().execute(sql)
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_executemany_counts_as_a_query(tmp_path):
    code = route('''
name = request.form["name"]
sqlite3.connect("x.db").cursor().executemany("INSERT INTO t VALUES ('" + name + "')", [])
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_a_value_only_in_the_parameters_is_not_flagged(tmp_path):
    code = route('''
name = request.args.get("name")
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = ?", (name,))
''')
    assert sqli_paths(tmp_path, code) == []


def test_one_finding_per_route_at_the_first_unsafe_query(tmp_path):
    code = route('''
name = request.args.get("name")
cursor = sqlite3.connect("x.db").cursor()
cursor.execute("SELECT * FROM a WHERE n = '" + name + "'")
cursor.execute("SELECT * FROM b WHERE n = '" + name + "'")
''')
    findings = sqli_findings(tmp_path, code)
    assert len(findings) == 1
    assert findings[0]["line_number"] == 10  # the first .execute line, not the second (line 11)


def test_a_url_variable_with_an_int_converter_is_not_a_source(tmp_path):
    # Flask only lets digits through for <int:...>, so it cannot carry SQL.
    code = HEADER + '''
@app.route("/user/<int:user_id>")
def by_number(user_id):
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE id = " + str(user_id))

@app.route("/user/<name>")
def by_name(name):
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = '" + name + "'")

@app.route("/file/<path:where>")
def by_path(where):
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE p = '" + where + "'")
'''
    assert sqli_paths(tmp_path, code) == ["/file/<path:where>", "/user/<name>"]


def test_a_url_variable_the_function_does_not_take_is_ignored(tmp_path):
    # Flask would refuse to start this app; the point is that we only follow real arguments.
    code = HEADER + '''
@app.route("/store/<n>")
def store(name):
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE s = '" + name + "'")
'''
    assert sqli_paths(tmp_path, code) == []


def test_a_name_from_another_function_is_not_followed(tmp_path):
    # Known limit: a value passed into a helper that builds the query is not followed.
    code = HEADER + '''
def find(name):
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = '" + name + "'")

@app.route("/x")
def view():
    find(request.args.get("name"))
    return "ok"
'''
    assert sqli_paths(tmp_path, code) == []


def test_an_unknown_function_does_not_clean_a_value(tmp_path):
    # We cannot tell what clean() does, so only int() and float() count as cleaning.
    code = route('''
name = clean(request.args.get("name"))
sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = '" + name + "'")
''')
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_a_route_with_login_protection_is_checked_too(tmp_path):
    code = HEADER + '''
def login_required(f):
    return f

@app.route("/x")
@login_required
def view():
    name = request.args.get("name")
    sqlite3.connect("x.db").cursor().execute("SELECT * FROM t WHERE n = '" + name + "'")
'''
    assert sqli_paths(tmp_path, code) == ["/x"]


def test_other_rules_are_not_changed_by_the_new_rule(tmp_path):
    # The sample app has no login at all, so every route is still a missing_login suspect.
    missing_login = [f for f in RESULT["findings"] if f["problem_type"] == "missing_login"]
    assert len(missing_login) == 17