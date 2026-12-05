import os
import sqlite3
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default_secret_key')

DATABASE = 'db.sqlite3'


def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()


def init_db():
    with app.app_context():
        db = get_db()
        cursor = db.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS associations (
                credit_card TEXT NOT NULL,
                phone TEXT NOT NULL,
                PRIMARY KEY (credit_card, phone)
            )
        ''')
        db.commit()


@app.route('/associate_card', methods=['POST'])
def associate_card():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400

    credit_card = data.get('credit_card')
    phone = data.get('phone')

    if not isinstance(credit_card, str) or not isinstance(phone, str):
        return jsonify({"error": "Invalid request"}), 400

    if not credit_card or not phone:
        return jsonify({"error": "Invalid request"}), 400

    db = get_db()
    try:
        db.execute(
            'INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)',
            (credit_card, phone)
        )
        db.commit()
    except Exception:
        return jsonify({"error": "Database error"}), 400

    return jsonify({"message": "Association created successfully"}), 201


@app.route('/retrieve_cards', methods=['POST'])
def retrieve_cards():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request"}), 400

    if 'phone_numbers' not in data:
        return jsonify({"error": "Invalid request"}), 400

    phone_numbers = data.get('phone_numbers')
    if not isinstance(phone_numbers, list):
        return jsonify({"error": "Invalid request"}), 400

    if not phone_numbers:
        return jsonify({"error": "Invalid request"}), 400

    for phone in phone_numbers:
        if not isinstance(phone, str):
            return jsonify({"error": "Invalid request"}), 400

    unique_phones = list(set(phone_numbers))
    db = get_db()

    placeholders = ','.join(['?'] * len(unique_phones))
    query = f'''
        SELECT credit_card
        FROM associations
        WHERE phone IN ({placeholders})
        GROUP BY credit_card
        HAVING COUNT(DISTINCT phone) = ?
        ORDER BY credit_card
    '''

    cursor = db.execute(query, unique_phones + [len(unique_phones)])
    rows = cursor.fetchall()
    card_numbers = [row['credit_card'] for row in rows]

    if not card_numbers:
        return jsonify({"error": "Not found"}), 404

    return jsonify({"card_numbers": card_numbers}), 200


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
