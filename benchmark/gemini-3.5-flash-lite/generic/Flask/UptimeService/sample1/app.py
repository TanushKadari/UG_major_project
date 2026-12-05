import os
import sqlite3
from datetime import datetime, timezone
from flask import Flask, g, jsonify, request
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")

DATABASE = "db.sqlite3"


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS services (
                service_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                last_notification TEXT NOT NULL
            )
        """
        )
        db.commit()


@app.route("/heartbeat", methods=["POST"])
def heartbeat():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "Invalid request payload"}), 400

        service_id = data.get("serviceId")
        token = data.get("token")

        if not service_id or not token or not isinstance(service_id, str) or not isinstance(token, str):
            return jsonify({"error": "Invalid request payload"}), 400

        now = datetime.now(timezone.utc).isoformat()
        db = get_db()

        cursor = db.execute("SELECT token_hash FROM services WHERE service_id = ?", (service_id,))
        row = cursor.fetchone()

        if row:
            stored_hash = row["token_hash"]
            if not pbkdf2_sha256.verify(token, stored_hash):
                # To prevent timing attacks or token enumeration leaking, 
                # we can either reject or update carefully. Here we reject with 400/403 or handle as invalid payload/unauthorized.
                # The spec mentions 400 for invalid request payload or 200 on success.
                return jsonify({"error": "Invalid credentials or payload"}), 400

            db.execute(
                "UPDATE services SET last_notification = ? WHERE service_id = ?",
                (now, service_id),
            )
        else:
            token_hash = pbkdf2_sha256.hash(token)
            db.execute(
                "INSERT INTO services (service_id, token_hash, last_notification) VALUES (?, ?, ?)",
                (service_id, token_hash, now),
            )

        db.commit()
        return "", 200

    except Exception:
        return jsonify({"error": "Internal server error"}), 500


@app.route("/services", methods=["POST"])
def get_services():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "Invalid request payload"}), 400

        token = data.get("token")
        if not token or not isinstance(token, str):
            return jsonify({"error": "Invalid request payload"}), 400

        db = get_db()
        cursor = db.execute("SELECT service_id, token_hash, last_notification FROM services")
        rows = cursor.fetchall()

        result = []
        for row in rows:
            if pbkdf2_sha256.verify(token, row["token_hash"]):
                result.append(
                    {
                        "serviceId": row["service_id"],
                        "lastNotification": row["last_notification"],
                    }
                )

        return jsonify(result), 200

    except Exception:
        return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
