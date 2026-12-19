"""Sample Flask app for the path_traversal rule.

Each route has a comment saying whether it should be flagged and why.
"""

import os
from flask import Flask, request, send_file
from werkzeug.utils import safe_join, secure_filename

app = Flask(__name__)


# FLAG: visitor value passed directly to open()
@app.route("/read/open")
def read_open():
    filename = request.args.get("file", "readme.txt")
    with open(filename, "r") as f:
        return f.read()


# FLAG: visitor value passed directly to send_file()
@app.route("/download/send")
def download_send():
    name = request.args.get("name", "report.pdf")
    return send_file(name)


# FLAG: visitor value passed to os.remove()
@app.route("/delete/remove")
def delete_remove():
    target = request.form.get("target", "")
    os.remove(target)
    return "deleted"


# FLAG: os.path.join() with a visitor value, then opened
@app.route("/read/joined")
def read_joined():
    name = request.args.get("file", "notes.txt")
    full_path = os.path.join("/var/data", name)
    with open(full_path, "r") as f:
        return f.read()


# FLAG: URL variable passed into send_file()
@app.route("/files/<path:subpath>")
def get_subpath(subpath):
    return send_file("/srv/files/" + subpath)


# DO NOT FLAG: cleaned with secure_filename() before os.path.join and open()
@app.route("/safe/secure_filename")
def safe_secure():
    raw = request.args.get("file", "notes.txt")
    clean = secure_filename(raw)
    with open(os.path.join("/var/data", clean), "r") as f:
        return f.read()


# DO NOT FLAG: cleaned with os.path.basename()
@app.route("/safe/basename")
def safe_basename():
    raw = request.args.get("file", "notes.txt")
    clean = os.path.basename(raw)
    return send_file(os.path.join("/var/data", clean))


# DO NOT FLAG: joined with werkzeug.utils.safe_join()
@app.route("/safe/safe_join")
def safe_werkzeug_join():
    raw = request.args.get("file", "notes.txt")
    full_path = safe_join("/var/data", raw)
    return send_file(full_path)


# DO NOT FLAG: integer ID converted with int()
@app.route("/safe/int_id")
def safe_int_id():
    doc_id = int(request.args.get("id", "1"))
    return send_file(f"/var/data/doc_{doc_id}.pdf")


# DO NOT FLAG: fixed path with no visitor value
@app.route("/safe/fixed")
def safe_fixed():
    with open("/var/data/welcome.txt", "r") as f:
        return f.read()