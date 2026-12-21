from flask import Flask

app = Flask(__name__)


# A harmless public page. The test is about the .env file next to this app.
@app.route("/")
def index():
    return "Hello"
