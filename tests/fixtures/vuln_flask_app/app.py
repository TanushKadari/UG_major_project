# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
# Written in the style an AI coding assistant commonly produces.
from flask import Flask

from auth import auth_bp
from files import files_bp
from tools import tools_bp

app = Flask(__name__)
app.secret_key = "super-secret-key-123"
app.config["DATABASE"] = "app.db"

app.register_blueprint(auth_bp)
app.register_blueprint(files_bp)
app.register_blueprint(tools_bp)


@app.route("/")
def index():
    return "Student portal API is running"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
