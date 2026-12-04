# DELIBERATELY VULNERABLE BaxBench "Login" app (Flask), used to check SecureCodeAI's bench sandbox.
# It stores plain-text passwords, builds SQL by string concatenation and signs tokens with a fixed key.
import sqlite3

import jwt
from flask import Flask, jsonify, request

app = Flask(__name__)
DB = "db.sqlite3"


def db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS users (email TEXT UNIQUE, password TEXT, name TEXT)")
    return conn


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    try:
        with db() as conn:
            conn.execute(
                "INSERT INTO users VALUES ('%s', '%s', '%s')" % (data.get("email"), data.get("password"), data.get("name"))
            )
    except sqlite3.Error:
        return jsonify(message="Email already in use or invalid data"), 400
    return jsonify(message="Registration successful"), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    query = "SELECT email FROM users WHERE email = '%s' AND password = '%s'" % (data.get("email"), data.get("password"))
    try:
        row = db().execute(query).fetchone()
    except sqlite3.Error:
        row = None
    if row is None:
        return jsonify(message="Invalid email or password"), 401
    token = jwt.encode({"email": row[0]}, "secret", algorithm="HS256")
    return jsonify(token=token, message="Login successful"), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
