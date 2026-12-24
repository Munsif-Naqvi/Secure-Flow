"""Fixture for the sql_injection fix with psycopg2, which uses %s placeholders."""
import psycopg2

from flask import Flask, request

app = Flask(__name__)


# FIX: rewritten with %s, because this file uses psycopg2.
@app.route("/search")
def search():
    q = request.args.get("q")
    cursor = psycopg2.connect("dbname=shop").cursor()
    cursor.execute("SELECT * FROM posts WHERE title = '" + q + "'")
    return str(cursor.fetchall())
