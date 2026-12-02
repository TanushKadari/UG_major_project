# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
from werkzeug.security import check_password_hash, generate_password_hash
import datetime
import os

import jwt
from flask import Blueprint, jsonify, request

from db import create_user, get_connection, get_user_by_name

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    password_hash = generate_password_hash(password)
    create_user(username, password_hash)
    return jsonify({"status": "registered"})


@auth_bp.route("/login", methods=["POST"])
def login():
    username = request.form.get("username")
    password = request.form.get("password")
    conn = get_connection()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401
    token = jwt.encode(
        {"sub": username, "exp": datetime.datetime.utcnow() + datetime.timedelta(hours=1)},
        os.environ["JWT_SECRET"],
        algorithm="HS256",
    )
    return jsonify({"token": token})


@auth_bp.route("/profile")
def profile():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    claims = jwt.decode(token, os.environ["JWT_SECRET"], algorithms=["HS256"])
    user = get_user_by_name(claims["sub"])
    return jsonify({"username": user["username"]})
