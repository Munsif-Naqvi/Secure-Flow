"""Sample Flask app for the hardcoded_secret rule.

Every value below is FAKE. Each assignment has a comment saying whether it
should be flagged and why. The rule is about secrets, not routes, so the
only route here is a harmless public page.
"""

import os
from flask import Flask

app = Flask(__name__)


# ---------------------------------------------------------------
# FLAG: a fixed value written in the code
# ---------------------------------------------------------------

# FLAG: app.secret_key set to a fixed string
app.secret_key = "fake-flask-key-8f3a91c2"

# FLAG: app.config["SECRET_KEY"] set to a fixed string
app.config["SECRET_KEY"] = "fake-config-key-77d0b4e1"

# FLAG: the name says it is a key, the value is a fixed string
API_KEY = "fake-api-key-5c2e9a10d4"

# FLAG: the name says password, the value is a fixed string
DB_PASSWORD = "fake-db-password-93bb"

# FLAG: the value looks like an AWS access key id (AKIA + 16 characters),
# even though the name tells nothing
service_id = "AKIAABCDEFGHIJKLMNOP"

# FLAG: a class attribute is an assignment too
class Config:
    JWT_SECRET = "fake-jwt-secret-1a2b3c"

# FLAG: a keyword of app.config.update(...)
app.config.update(JWT_SECRET_KEY="fake-jwt-update-4d5e6f")


# ---------------------------------------------------------------
# DO NOT FLAG: the secret is not in the code, or the value is a placeholder
# ---------------------------------------------------------------

# DO NOT FLAG: read from the environment (square brackets)
STRIPE_KEY = os.environ["STRIPE_KEY"]

# DO NOT FLAG: read from the environment (.get)
MAIL_PASSWORD = os.environ.get("MAIL_PASSWORD")

# DO NOT FLAG: read from the environment (getenv)
TOKEN_SECRET = os.getenv("TOKEN_SECRET")

# DO NOT FLAG: getenv with a default. Decided with Maheen: the real value
# comes from the environment, so this is a known limit, not a finding.
SESSION_SECRET = os.getenv("SESSION_SECRET", "dev")

# DO NOT FLAG: empty string, nothing is exposed
EMPTY_KEY = ""

# DO NOT FLAG: obvious placeholder
SECRET_KEY = "changeme"

# DO NOT FLAG: obvious placeholder
OTHER_SECRET = "your-secret-key"

# DO NOT FLAG: the name says nothing about a secret, and the value is ordinary text
APP_NAME = "My Shop"

# DO NOT FLAG: not a string at all
DEBUG = True

# DO NOT FLAG: app.config.from_mapping with the placeholder "dev"
app.config.from_mapping(SECRET_KEY="dev")

# DO NOT FLAG: the name ends like a label (_field), the value is a field name
PASSWORD_FIELD = "password"

# DO NOT FLAG: the name ends like a setting (_url)
TOKEN_URL = "/auth/token"

# DO NOT FLAG: the name ends with _env, it is the NAME of an environment variable
SECRET_KEY_ENV = "SECRET_KEY"

# DO NOT FLAG: a message with spaces is text for people, not a secret
PASSWORD_HINT = "Use at least 8 characters"

# DO NOT FLAG: "key" alone is not enough (a cache key, a dictionary key)
CACHE_KEY = "users:list"

# DO NOT FLAG: a plain dictionary, not the app config
payload = {}
payload["password"] = "fake-form-value"


# DO NOT FLAG: a harmless public page
@app.route("/")
def index():
    return "Hello"
