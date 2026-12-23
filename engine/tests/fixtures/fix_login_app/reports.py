"""A second file that does not import login_required yet."""
from flask import Blueprint, request

bp = Blueprint("reports", __name__, url_prefix="/reports")


# Flagged: the fix adds @login_required and copies the import from app.py.
@bp.route("/monthly")
def monthly():
    return "report for " + request.args.get("month", "")
