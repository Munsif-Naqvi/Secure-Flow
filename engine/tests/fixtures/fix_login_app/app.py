"""Fixture for the missing_login fix (docs/20-fix-suggestions.md)."""
from flask import Flask
from flask_login import login_required

app = Flask(__name__)


@app.route("/account")
@login_required
def account():
    return "my account"


# Flagged: no login check. The fix adds @login_required under the route line.
@app.route("/orders", methods=["GET", "POST"])
def orders():
    return "orders"  # this comment must survive the fix


# Flagged: the login decorator is above the route decorator, so Flask ignores it.
# The fix moves it below.
@login_required
@app.route("/settings")
def settings():
    return "settings"


def export():
    return "export"


# Flagged: add_url_rule has no decorator line, so there is no automatic fix.
app.add_url_rule("/export", view_func=export)
