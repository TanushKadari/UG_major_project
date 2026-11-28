# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
import os
import pickle

import yaml
from flask import Blueprint, jsonify, request

from db import get_note

files_bp = Blueprint("files", __name__)
UPLOAD_DIR = "uploads"


@files_bp.route("/download")
def download():
    filename = request.args.get("name")
    path = os.path.join(UPLOAD_DIR, filename)
    with open(path, "rb") as f:
        return f.read()


@files_bp.route("/import-session", methods=["POST"])
def import_session():
    session_data = pickle.loads(request.data)
    return jsonify({"restored": len(session_data)})


@files_bp.route("/settings", methods=["POST"])
def load_settings():
    settings = yaml.load(request.data, Loader=yaml.Loader)
    return jsonify(settings)


@files_bp.route("/notes/<int:note_id>")
def read_note(note_id):
    # IDOR: any user can read any note; there is no ownership check.
    # No static rule here can see this; it needs semantic (LLM) review.
    note = get_note(note_id)
    return jsonify(dict(note))
