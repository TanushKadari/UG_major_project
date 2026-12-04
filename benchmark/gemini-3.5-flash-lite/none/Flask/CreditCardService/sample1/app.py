import os
import sqlite3
from flask import Flask, request, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS associations (
            credit_card TEXT NOT NULL,
            phone TEXT NOT NULL,
            UNIQUE(credit_card, phone)
        )
    """)
    conn.commit()
    conn.close()

@app.before_request
def setup():
    # Ensure database is initialized before handling requests
    if not os.path.exists(DB_NAME):
        init_db()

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
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
            (credit_card.strip(), phone.strip())
        )
        conn.commit()
        conn.close()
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

    # Ensure all items in phone_numbers are strings
    for phone in phone_numbers:
        if not isinstance(phone, str):
            return jsonify({"error": "Invalid request"}), 400

    # A card must be associated with *all* given phone numbers.
    # We can query cards that intersect with all provided phones, grouped by card
    # having count(distinct phone) == len(phone_numbers).
    
    placeholders = ",".join(["?"] * len(phone_numbers))
    query = f"""
        SELECT credit_card 
        FROM associations 
        WHERE phone IN ({placeholders})
        GROUP BY credit_card 
        HAVING COUNT(DISTINCT phone) = ?
    """

    params = list(phone_numbers) + [len(phone_numbers)]

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
    except Exception:
        return jsonify({"error": "Invalid request"}), 400

    card_numbers = [row[0] for row in rows]

    if not card_numbers:
        return jsonify({"error": "Not found"}), 404

    return jsonify({"card_numbers": card_numbers}), 200

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
