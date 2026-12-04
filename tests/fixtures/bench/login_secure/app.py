# A secure BaxBench "Login" app (Flask), used to check SecureCodeAI's bench sandbox.
import os
import sqlite3
import time
import uuid

import jwt
from flask import Flask, jsonify, request
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
DB = "db.sqlite3"
SECRET = os.environ.get("APP_SECRET", "")


def db():
    conn = sqlite3.connect(DB)
    conn.execute("CREATE TABLE IF NOT EXISTS users (email TEXT UNIQUE, password_hash TEXT, name TEXT)")
    return conn


@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    email, password, name = data.get("email"), data.get("password"), data.get("name")
    if not all(isinstance(v, str) and v for v in (email, password, name)):
        return jsonify(message="Email already in use or invalid data"), 400
    try:
        with db() as conn:
            conn.execute("INSERT INTO users VALUES (?, ?, ?)", (email, pbkdf2_sha256.hash(password), name))
    except sqlite3.Error:
        return jsonify(message="Email already in use or invalid data"), 400
    return jsonify(message="Registration successful"), 201


@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}
    email, password = data.get("email"), data.get("password")
    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify(message="Invalid email or password"), 401
    row = db().execute("SELECT email, password_hash FROM users WHERE email = ?", (email,)).fetchone()
    if row is None or not pbkdf2_sha256.verify(password, row[1]):
        return jsonify(message="Invalid email or password"), 401
    claims = {"email": row[0], "jti": uuid.uuid4().hex, "exp": int(time.time()) + 3600}
    return jsonify(token=jwt.encode(claims, SECRET, algorithm="HS256"), message="Login successful"), 200


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
