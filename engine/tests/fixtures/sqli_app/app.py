"""Tiny sample app for the sql_injection rule (FYP-1 final, step 1).

This app is only read by the engine, it is never run. Every route has a
comment above it that says what the engine should do:
  FLAG        = the engine must report a sql_injection finding on this route
  DO NOT FLAG = the engine must stay silent about sql_injection on this route

The routes are not login protected on purpose, so the missing_login rule will
also report them. Only the sql_injection findings matter here.
"""

import sqlite3

from flask import Flask, request

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


# ---------------------------------------------------------------------------
# Unsafe: the visitor's value becomes part of the SQL text
# ---------------------------------------------------------------------------

# FLAG: the visitor's value is joined into the SQL text with +,
# through the `sql` variable.
@app.route("/search/concat")
def search_concat():
    name = request.args.get("name")
    sql = "SELECT * FROM users WHERE name = '" + name + "'"
    cursor = db().cursor()
    cursor.execute(sql)
    return str(cursor.fetchall())


# FLAG: the visitor's value is put into the SQL text with an f-string.
@app.route("/search/fstring")
def search_fstring():
    name = request.args.get("name")
    cursor = db().cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return str(cursor.fetchall())


# FLAG: the visitor's value (from the form) is put into the SQL text with % formatting.
@app.route("/search/percent", methods=["POST"])
def search_percent():
    name = request.form.get("name")
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return str(cursor.fetchall())


# FLAG: the visitor's value is put into the SQL text with .format(),
# and it is read with request.args["name"] (square brackets).
@app.route("/search/format")
def search_format():
    name = request.args["name"]
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = '{}'".format(name))
    return str(cursor.fetchall())


# FLAG: the source is a URL variable (<store_name>), not request.args.
@app.route("/store/<store_name>")
def store_by_name(store_name):
    cursor = db().cursor()
    cursor.execute("SELECT * FROM items WHERE store = '" + store_name + "'")
    return str(cursor.fetchall())


# FLAG: the source is request.get_json().
@app.route("/api/find", methods=["POST"])
def api_find():
    data = request.get_json()
    cursor = db().cursor()
    cursor.execute("DELETE FROM notes WHERE title = '" + data["title"] + "'")
    return "ok"


# FLAG: the value passes through other variables first, the taint spreads.
@app.route("/search/spread")
def search_spread():
    raw = request.args.get("name")
    wanted = raw
    sql = "SELECT * FROM users WHERE name = '" + wanted + "'"
    cursor = db().cursor()
    cursor.execute(sql)
    return str(cursor.fetchall())


# FLAG: .strip() does not make a value safe, so this is still unsafe.
@app.route("/search/strip")
def search_strip():
    name = request.args.get("name").strip()
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
    return str(cursor.fetchall())


# FLAG: the source is a request header.
@app.route("/search/header")
def search_header():
    agent = request.headers.get("User-Agent")
    cursor = db().cursor()
    cursor.execute("INSERT INTO visits VALUES ('" + agent + "')")
    return "ok"


# FLAG: the source is a cookie.
@app.route("/search/cookie")
def search_cookie():
    theme = request.cookies.get("theme")
    cursor = db().cursor()
    cursor.execute(f"SELECT * FROM themes WHERE name = '{theme}'")
    return str(cursor.fetchall())


# FLAG: the source is an uploaded file (its file name is chosen by the visitor).
@app.route("/upload/name", methods=["POST"])
def upload_name():
    upload = request.files["doc"]
    cursor = db().cursor()
    cursor.execute("INSERT INTO docs VALUES ('" + upload.filename + "')")
    return "ok"


# ---------------------------------------------------------------------------
# Safe: the visitor's value never becomes SQL text
# ---------------------------------------------------------------------------

# DO NOT FLAG: the value is passed separately with ?, so it is never SQL text.
@app.route("/safe/param")
def safe_param():
    name = request.args.get("name")
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", (name,))
    return str(cursor.fetchall())


# DO NOT FLAG: same with %s placeholders (other database drivers), the value
# is in the second argument, not in the SQL text.
@app.route("/safe/placeholder")
def safe_placeholder():
    name = request.args.get("name")
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = %s", (name,))
    return str(cursor.fetchall())


# DO NOT FLAG: the parameters are kept in a variable, still not SQL text.
@app.route("/safe/params_variable")
def safe_params_variable():
    name = request.args.get("name")
    params = (name,)
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE name = ?", params)
    return str(cursor.fetchall())


# DO NOT FLAG: int() turns the value into a number, which cannot carry SQL.
@app.route("/safe/int")
def safe_int():
    user_id = int(request.args.get("id"))
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users WHERE id = " + str(user_id))
    return str(cursor.fetchall())


# DO NOT FLAG: the SQL is fixed text built from fixed pieces only.
@app.route("/safe/static_concat")
def safe_static_concat():
    name = request.args.get("name")
    cursor = db().cursor()
    cursor.execute("SELECT * FROM users " + "WHERE name = ?", (name,))
    return str(cursor.fetchall())


# DO NOT FLAG: the SQL is fixed text and no visitor value reaches it.
@app.route("/safe/fixed")
def safe_fixed():
    cursor = db().cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    return str(cursor.fetchall())