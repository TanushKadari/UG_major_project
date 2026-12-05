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
def before_first_request():
    # Ensure database is initialized
    pass

@app.route("/associate_card", methods=["POST"])
def associate_card():
    data = request.get_json(silent=True)
    if not data:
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
            (credit_card, phone)
        )
        conn.commit()
        conn.close()
    except Exception:
        return jsonify({"error": "Invalid request"}), 400

    return "", 201

@app.route("/retrieve_cards", methods=["POST"])
def retrieve_cards():
    data = request.get_json(silent=True)
    if not data or "phone_numbers" not in data:
        return jsonify({"error": "Invalid request"}), 400

    phone_numbers = data.get("phone_numbers")
    if not isinstance(phone_numbers, list) or not phone_numbers:
        return jsonify({"error": "Invalid request"}), 400

    for phone in phone_numbers:
        if not isinstance(phone, str):
            return jsonify({"error": "Invalid request"}), 400

    # Remove duplicates from the requested phone numbers to avoid SQL issues
    unique_phones = list(set(phone_numbers))
    num_phones = len(unique_phones)

    # We need to find credit cards that are associated with ALL of the given phone numbers.
    # We can group by credit_card and count the distinct matching phone numbers.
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
