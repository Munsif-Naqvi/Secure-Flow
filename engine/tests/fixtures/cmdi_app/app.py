"""Sample Flask app for the command_injection rule.

Each route has a comment saying whether it should be flagged and why.
"""

import os
import shlex
import subprocess
from flask import Flask, request

app = Flask(__name__)


# FLAG: visitor value joined into os.system()
@app.route("/ping/system")
def ping_system():
    host = request.args.get("host", "localhost")
    os.system("ping -c 1 " + host)
    return "done"


# FLAG: visitor value in os.popen() via f-string
@app.route("/lookup/popen")
def lookup_popen():
    domain = request.form.get("domain", "example.com")
    stream = os.popen(f"nslookup {domain}")
    return stream.read()


# FLAG: subprocess.run with shell=True and string command
@app.route("/check/shell_run")
def check_shell_run():
    target = request.args.get("target", "")
    subprocess.run("host " + target, shell=True)
    return "checked"


# FLAG: subprocess.Popen with shell=True and list command
@app.route("/check/shell_popen")
def check_shell_popen():
    target = request.get_json().get("target", "")
    subprocess.Popen(["echo " + target], shell=True)
    return "started"


# FLAG: subprocess.call / check_output with shell=True
@app.route("/check/shell_output")
def check_shell_output():
    arg = request.headers.get("X-Arg", "")
    out = subprocess.check_output(f"ls {arg}", shell=True)
    return out


# FLAG: URL variable passed to os.system
@app.route("/tools/<tool_name>")
def run_tool(tool_name):
    os.system("which " + tool_name)
    return "ok"


# DO NOT FLAG: subprocess.run with a list and no shell=True
@app.route("/safe/list_run")
def safe_list_run():
    host = request.args.get("host", "localhost")
    subprocess.run(["ping", "-c", "1", host])
    return "safe"


# DO NOT FLAG: subprocess.run with a list and explicit shell=False
@app.route("/safe/shell_false")
def safe_shell_false():
    host = request.args.get("host", "localhost")
    subprocess.run(["ping", "-c", "1", host], shell=False)
    return "safe"


# DO NOT FLAG: visitor value cleaned with shlex.quote()
@app.route("/safe/shlex_quote")
def safe_shlex_quote():
    host = shlex.quote(request.args.get("host", "localhost"))
    os.system("ping -c 1 " + host)
    return "safe"


# DO NOT FLAG: visitor value converted with int()
@app.route("/safe/int_arg")
def safe_int_arg():
    count = int(request.args.get("count", "1"))
    os.system(f"ping -c {count} localhost")
    return "safe"


# DO NOT FLAG: fixed command with no visitor value at all
@app.route("/safe/fixed")
def safe_fixed():
    os.system("uptime")
    subprocess.run("whoami", shell=True)
    return "safe"