"""Sample Flask app for the template_injection rule.

Each route has a comment saying whether it should be flagged and why.
"""

from flask import Flask, render_template, render_template_string, request
from jinja2 import Environment, Template

app = Flask(__name__)


# FLAG: visitor value joined into render_template_string() template string
@app.route("/greet/concat")
def greet_concat():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello " + name + "</h1>")


# FLAG: f-string with visitor value passed to render_template_string()
@app.route("/greet/fstring")
def greet_fstring():
    bio = request.form.get("bio", "")
    return render_template_string(f"<p>{bio}</p>")


# FLAG: visitor value passed directly to jinja2.Template()
@app.route("/preview/jinja_template")
def preview_jinja_template():
    tpl_text = request.get_json().get("template", "")
    tpl = Template(tpl_text)
    return tpl.render(user="guest")


# FLAG: URL variable built into Environment().from_string()
@app.route("/banner/<text>")
def custom_banner(text):
    env = Environment()
    return env.from_string("<div>" + text + "</div>").render()


# DO NOT FLAG: render_template() with a template file and visitor value as context variable
@app.route("/safe/render_template")
def safe_render_template():
    name = request.args.get("name", "world")
    return render_template("page.html", name=name)


# DO NOT FLAG: fixed template string with visitor value passed as a keyword variable
@app.route("/safe/context_var")
def safe_context_var():
    name = request.args.get("name", "world")
    return render_template_string("<h1>Hello {{ name }}</h1>", name=name)


# DO NOT FLAG: jinja2.Template with a fixed string and visitor value in .render(...)
@app.route("/safe/jinja_context")
def safe_jinja_context():
    name = request.args.get("name", "world")
    tpl = Template("<h1>Hello {{ name }}</h1>")
    return tpl.render(name=name)


# DO NOT FLAG: fixed template string with no visitor value at all
@app.route("/safe/fixed")
def safe_fixed():
    return render_template_string("<h1>Welcome</h1>")