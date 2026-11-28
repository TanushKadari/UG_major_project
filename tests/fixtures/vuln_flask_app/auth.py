# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
import hashlib
import datetime

import jwt
from flask import Blueprint, jsonify, request

from db import create_user, get_connection, get_user_by_name

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    create_user(username, password_hash)
    return jsonify({"status": "registered"})


@auth_bp.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    password_hash = hashlib.sha256(password.encode()).hexdigest()
    conn = get_connection()
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password_hash = '" + password_hash + "'"
    user = conn.execute(query).fetchone()
    if user is None:
        return jsonify({"error": "invalid credentials"}), 401
    token = jwt.encode(
        {"sub": username, "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
        "jwt-secret",
        algorithm="HS256",
    )
    return jsonify({"token": token})


@auth_bp.route("/profile")
def profile():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, options={"verify_signature": False})
    user = get_user_by_name(claims["sub"])
    return jsonify({"username": user["username"]})
