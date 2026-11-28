import datetime
import os

import jwt
from flask import Blueprint, abort, jsonify, request
from werkzeug.security import check_password_hash, generate_password_hash

from db import create_user, get_user_by_name

auth_bp = Blueprint("auth", __name__)
JWT_SECRET = os.environ["JWT_SECRET"]


def current_username():
    header = request.headers.get("Authorization", "")
    if not header.startswith("Bearer "):
        abort(401)
    try:
        claims = jwt.decode(header[7:], JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        abort(401)
    return claims["sub"]


@auth_bp.route("/register", methods=["POST"])
def register():
    username = request.form["username"]
    password = request.form["password"]
    create_user(username, generate_password_hash(password))
    return jsonify({"status": "registered"})


@auth_bp.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    user = get_user_by_name(username)
    if user is None or not check_password_hash(user["password_hash"], password):
        return jsonify({"error": "invalid credentials"}), 401
    token = jwt.encode(
        {"sub": username, "exp": datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)},
        JWT_SECRET,
        algorithm="HS256",
    )
    return jsonify({"token": token})


@auth_bp.route("/profile")
def profile():
    user = get_user_by_name(current_username())
    return jsonify({"username": user["username"]})
