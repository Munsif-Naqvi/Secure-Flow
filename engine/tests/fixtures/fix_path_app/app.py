"""Fixture for the path_traversal fix (docs/20-fix-suggestions.md).

This file does not import secure_filename, so the fix must add
`from werkzeug.utils import secure_filename`. FIX = the visitor's part of the
path is wrapped in secure_filename(...), NO FIX = refused with a reason.
"""
import os

from flask import Flask, request, send_file

app = Flask(__name__)
BASE = "/srv/reports"


# FIX: only the visitor's part is wrapped; BASE is the developer's own folder.
@app.route("/report")
def report():
    return send_file(os.path.join(BASE, request.args.get("name", "")))


# FIX: an f-string path.
@app.route("/invoice")
def invoice():
    number = request.args.get("n", "")
    with open(f"/srv/invoices/{number}.pdf", "rb") as handle:
        return handle.read()


# NO FIX: the path is built in two steps.
@app.route("/log")
def log():
    name = request.args.get("name", "")
    path = os.path.join(BASE, name)
    path = path + ".log"
    with open(path) as handle:
        return handle.read()
