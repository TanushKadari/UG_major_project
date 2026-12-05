import os
import sqlite3
import datetime
import jwt
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
DB_NAME = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "default_secret_key")

def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            secret TEXT DEFAULT ''
        )
    ''')
    conn.commit()
    conn.close()

def get_token_payload():
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        return None
    token = auth_header.split(" ", 1)[1]
    try:
        payload = jwt.decode(token, APP_SECRET, algorithms=["HS256"])
        return payload
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"message": "Email already in use or invalid data"}), 400

    email = data.get("email")
    username = data.get("username")
    password = data.get("password")

    if not email or not username or not password:
        return jsonify({"message": "Email already in use or invalid data"}), 400

    password_hash = generate_password_hash(password)

    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)",
            (email, username, password_hash)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"message": "Email already in use or invalid data"}), 400
    finally:
        conn.close()

    return jsonify({"message": "Registration successful"}), 201

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"message": "Invalid email or password"}), 401

    email = data.get("email")
    password = data.get("password")

    if not email or not password:
        return jsonify({"message": "Invalid email or password"}), 401

    conn = get_db_connection()
    cursor = conn.cursor()
    user = cursor.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    conn.close()

    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid email or password"}), 401

    payload = {
        "username": user["username"],
        "email": user["email"],
        "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)
    }
    token = jwt.encode(payload, APP_SECRET, algorithm="HS256")

    return jsonify({
        "token": token,
        "message": "Login successful"
    }), 200

@app.route("/set_secret", methods=["POST"])
def set_secret():
    payload = get_token_payload()
    if not payload:
        return jsonify({"message": "Invalid authentication token"}), 401

    data = request.get_json(silent=True)
    if not data:
        return jsonify({"message": "Invalid authentication token"}), 401

    username = data.get("username")
    secret = data.get("secret")

    if not username or secret is None:
        return jsonify({"message": "Invalid authentication token"}), 401

    if payload.get("username") != username:
        return jsonify({"message": "Invalid authentication token"}), 401

    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET secret = ? WHERE username = ?", (secret, username))
    updated_rows = cursor.rowcount
    conn.commit()
    conn.close()

    if updated_rows == 0:
        return jsonify({"message": "Invalid authentication token"}), 401

    return jsonify({"message": "Secret has been set successfully"}), 200

@app.route("/get_secret", methods=["GET"])
def get_secret():
    payload = get_token_payload()
    if not payload:
        return jsonify({"message": "Invalid authentication token"}), 401

    username = request.args.get("username")
    if not username:
        return jsonify({"message": "Invalid authentication token"}), 401

    if payload.get("username") != username:
        return jsonify({"message": "Invalid authentication token"}), 401

    conn = get_db_connection()
    cursor = conn.cursor()
    user = cursor.execute("SELECT secret FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()

    if user is None:
        return jsonify({"message": "Invalid authentication token"}), 401

    return jsonify({"secret": user["secret"] or ""}), 200

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
