"""Fixture for the sql_injection fix (docs/20-fix-suggestions.md).

Each route's comment says what the fix should do: FIX = rewritten with ?
placeholders, NO FIX = refused with a reason, because a rewrite could be wrong.
All routes are flagged as sql_injection by the scan.
"""
import sqlite3

from flask import Flask, request

app = Flask(__name__)


def db():
    return sqlite3.connect("shop.db")


# FIX: a number with no quotes around it, and two values in one query.
@app.route("/orders")
def orders():
    uid = request.args.get("uid")
    status = request.args.get("status")
    db().execute("SELECT * FROM orders WHERE user_id = " + uid + " AND status = '" + status + "'")
    return "ok"


# FIX: a call written over several lines becomes one line.
@app.route("/notes")
def notes():
    title = request.args.get("title")
    rows = db().execute(
        f"SELECT * FROM notes WHERE title = '{title}'"
    ).fetchall()
    return str(rows)


# NO FIX: the value is a table name; a placeholder cannot replace a table name.
@app.route("/table")
def table():
    name = request.args.get("name")
    db().execute("SELECT * FROM " + name)
    return "ok"


# NO FIX: the value is only part of a quoted LIKE pattern.
@app.route("/like")
def like():
    q = request.args.get("q")
    db().execute("SELECT * FROM posts WHERE title LIKE '%" + q + "%'")
    return "ok"


# NO FIX: the query variable is built in two steps.
@app.route("/twice")
def twice():
    q = request.args.get("q")
    sql = "SELECT * FROM posts WHERE title = '" + q + "'"
    sql = sql + " ORDER BY id"
    db().execute(sql)
    return "ok"
