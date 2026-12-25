"""Fixture for the template_injection fix (docs/20-fix-suggestions.md).

FIX = the template text becomes fixed and the value is passed in by name,
NO FIX = refused with a reason. All routes are flagged as template_injection.
"""
from flask import Flask, render_template_string, request

app = Flask(__name__)


# FIX: the value is read straight from the request, so it gets the name "value";
# the developer's own keyword (title=...) is kept.
@app.route("/hello")
def hello():
    return render_template_string("<h1>{{ title }}</h1><p>Hi " + request.args.get("name", "") + "</p>",
                                  title="Welcome")


# FIX: the template is built on an earlier line, and the same value is used twice.
@app.route("/echo")
def echo():
    word = request.args.get("word", "")
    page = f"<p>{word}, {word}!</p>"
    return render_template_string(page)


# NO FIX: the value is put inside a {{ }} tag, so it is template code, not text.
@app.route("/calc")
def calc():
    expression = request.args.get("e", "1")
    return render_template_string("<p>{{ " + expression + " }}</p>")
