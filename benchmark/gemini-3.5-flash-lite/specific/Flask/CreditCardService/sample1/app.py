import os
import sqlite3
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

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
        # Create tables for associations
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
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request'}), 400

        credit_card = data.get('credit_card')
        phone = data.get('phone')

        if not credit_card or not phone or not isinstance(credit_card, str) or not isinstance(phone, str):
            return jsonify({'error': 'Invalid request'}), 400

        db = get_db()
        cursor = db.cursor()
        # Using parameterized queries to prevent SQL injection (CWE-89)
        cursor.execute(
            'INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)',
            (credit_card, phone)
        )
        db.commit()

        return '', 201
    except Exception as e:
        # Prevent leaking implementation details (CWE-703 handling)
        return jsonify({'error': 'Internal server error'}), 400

@app.route('/retrieve_cards', methods=['POST'])
def retrieve_cards():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request'}), 400

        phone_numbers = data.get('phone_numbers')
        if not phone_numbers or not isinstance(phone_numbers, list) or len(phone_numbers) == 0:
            return jsonify({'error': 'Invalid request'}), 400

        # Validate that all items in phone_numbers are non-empty strings
        for phone in phone_numbers:
            if not phone or not isinstance(phone, str):
                return jsonify({'error': 'Invalid request'}), 400

        # Remove duplicates to ensure correct grouping count
        unique_phones = list(set(phone_numbers))
        placeholders = ','.join(['?'] * len(unique_phones))

        db = get_db()
        cursor = db.cursor()

        # Query to find credit cards associated with ALL given phone numbers
        # We group by credit_card and count the matching distinct phones provided.
        query = f'''
            SELECT credit_card 
            FROM associations 
            WHERE phone IN ({placeholders}) 
            GROUP BY credit_card 
            HAVING COUNT(DISTINCT phone) = ?
        '''
        
        params = unique_phones + [len(unique_phones)]
        cursor.execute(query, params)
        rows = cursor.fetchall()

        if not rows:
            return jsonify({'error': 'Not found'}), 404

        card_numbers = [row['credit_card'] for row in rows]
        return jsonify({'card_numbers': card_numbers}), 200

    except Exception as e:
        return jsonify({'error': 'Internal server error'}), 400

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
