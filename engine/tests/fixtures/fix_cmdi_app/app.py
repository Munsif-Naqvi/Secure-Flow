"""Fixture for the command_injection fix (docs/20-fix-suggestions.md).

FIX = rewritten as a list of arguments with no shell, NO FIX = refused with a
reason. This file imports os but not subprocess, so the os.system fix must
add `import subprocess`. All routes are flagged as command_injection.
"""
import os

from flask import Flask, request

app = Flask(__name__)


# FIX: os.system as a statement of its own becomes subprocess.run([...]).
@app.route("/ping")
def ping():
    host = request.args.get("host", "")
    os.system(f"ping -c 1 {host}")
    return "done"


# NO FIX: the exit code from os.system is used; subprocess.run returns something else.
@app.route("/ping-code")
def ping_code():
    host = request.args.get("host", "")
    code = os.system("ping -c 1 " + host)
    return str(code)


# NO FIX: a pipe is a shell feature that a list of arguments cannot keep.
@app.route("/grep")
def grep():
    name = request.args.get("name", "")
    os.system("ps aux | grep " + name)
    return "done"


# NO FIX: the value is glued to other text (@value), so it is not a word of its own.
@app.route("/dig")
def dig():
    host = request.args.get("host", "")
    os.system("dig @" + host)
    return "done"


# NO FIX: the visitor chooses the program itself.
@app.route("/run")
def run():
    os.system(request.args.get("cmd", ""))
    return "done"
