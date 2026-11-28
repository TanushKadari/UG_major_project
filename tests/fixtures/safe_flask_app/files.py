import json

import yaml
from flask import Blueprint, abort, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from auth import current_username
from db import get_note

files_bp = Blueprint("files", __name__)
UPLOAD_DIR = "uploads"


@files_bp.route("/download")
def download():
    filename = secure_filename(request.args.get("name", ""))
    if not filename:
        abort(400)
    return send_from_directory(UPLOAD_DIR, filename)


@files_bp.route("/import-session", methods=["POST"])
def import_session():
    session_data = json.loads(request.data)
    return jsonify({"restored": len(session_data)})


@files_bp.route("/settings", methods=["POST"])
def load_settings():
    settings = yaml.safe_load(request.data)
    return jsonify(settings)


@files_bp.route("/notes/<int:note_id>")
def read_note(note_id):
    note = get_note(note_id)
    if note is None or note["owner"] != current_username():
        abort(404)
    return jsonify(dict(note))
