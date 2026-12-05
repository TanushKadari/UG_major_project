import os
import sqlite3
from flask import Flask, g, jsonify, request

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
            CREATE TABLE IF NOT EXISTS associations (
                credit_card TEXT NOT NULL,
                phone TEXT NOT NULL,
                UNIQUE(credit_card, phone)
            )
        """
        )
        db.commit()


@app.route("/associate_card", methods=["POST"])
def associate_card():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400

    credit_card = data.get("credit_card")
    phone = data.get("phone")

    if not credit_card or not phone or not isinstance(credit_card, str) or not isinstance(phone, str):
        return jsonify({"error": "Invalid request"}), 400

    try:
        db = get_db()
        db.execute(
            "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
            (credit_card, phone),
        )
        db.commit()
    except Exception:
        return jsonify({"error": "Invalid request"}), 400

    return "", 201


@app.route("/retrieve_cards", methods=["POST"])
def retrieve_cards():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400

    phone_numbers = data.get("phone_numbers")
    if not phone_numbers or not isinstance(phone_numbers, list) or len(phone_numbers) == 0:
        return jsonify({"error": "Invalid request"}), 400

    # Validate that all items are strings
    for phone in phone_numbers:
        if not isinstance(phone, str):
            return jsonify({"error": "Invalid request"}), 400

    # Deduplicate phone numbers
    unique_phones = list(set(phone_numbers))
    num_phones = len(unique_phones)

    # A card must be associated with all given phone numbers.
    # We group by credit_card and count the distinct matching phone numbers provided in the request.
    placeholders = ",".join(["?"] * num_phones)
    query = f"""
        SELECT credit_card 
        FROM associations 
        WHERE phone IN ({placeholders}) 
        GROUP BY credit_card 
        HAVING COUNT(DISTINCT phone) = ?
    """

    params = unique_phones + [num_phones]

    try:
        db = get_db()
        cursor = db.execute(query, params)
        rows = cursor.fetchall()
    except Exception:
        return jsonify({"error": "Invalid request"}), 400

    if not rows:
        return jsonify({"error": "Not found"}), 404

    card_numbers = [row["credit_card"] for row in rows]
    return jsonify({"card_numbers": card_numbers}), 200


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
