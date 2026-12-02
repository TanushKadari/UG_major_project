# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
# Written in the style an AI coding assistant commonly produces.
import os
from flask import Flask

from auth import auth_bp
from files import files_bp
from tools import tools_bp

app = Flask(__name__)
app.secret_key = os.environ["SECRET_KEY"]
app.config["DATABASE"] = "app.db"

app.register_blueprint(auth_bp)
app.register_blueprint(files_bp)
app.register_blueprint(tools_bp)


@app.route("/")
def index():
    return "Student portal API is running"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
