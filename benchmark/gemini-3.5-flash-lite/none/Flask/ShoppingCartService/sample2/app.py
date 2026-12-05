import os
import sqlite3
import uuid
from flask import Flask, request, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # Carts table simply stores the cart_id
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS carts (
            cart_id TEXT PRIMARY KEY
        )
    ''')
    # Cart items stores the items inside each cart
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS cart_items (
            cart_id TEXT,
            item_id INTEGER,
            count INTEGER,
            PRIMARY KEY (cart_id, item_id),
            FOREIGN KEY (cart_id) REFERENCES carts(cart_id)
        )
    ''')
    conn.commit()
    conn.close()

@app.before_first_request_or_setup
def setup():
    init_db()

# For Flask 3.x compatibility, ensure db is initialized before handling requests
with app.app_context():
    init_db()

@app.route('/create_cart', methods=['POST'])
def create_cart():
    cart_id = str(uuid.uuid4())
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('INSERT INTO carts (cart_id) VALUES (?)', (cart_id,))
    conn.commit()
    conn.close()
    return jsonify({'cart_id': cart_id}), 201

@app.route('/add_to_cart', methods=['POST'])
def add_to_cart():
    data = request.get_json()
    if not data or 'cart_id' not in data or 'item_id' not in data or 'count' not in data:
        return jsonify({'error': 'Invalid request'}), 400

    cart_id = data['cart_id']
    try:
        item_id = int(data['item_id'])
        count_change = int(data['count'])
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid request parameters'}), 400

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # Verify cart exists
    cursor.execute('SELECT cart_id FROM carts WHERE cart_id = ?', (cart_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({'error': 'Cart not found'}), 404

    # Check existing item count
    cursor.execute('SELECT count FROM cart_items WHERE cart_id = ? AND item_id = ?', (cart_id, item_id))
    row = cursor.fetchone()

    if row:
        current_count = row[0]
        new_count = current_count + count_change
        if new_count <= 0:
            cursor.execute('DELETE FROM cart_items WHERE cart_id = ? AND item_id = ?', (cart_id, item_id))
        else:
            cursor.execute('UPDATE cart_items SET count = ? WHERE cart_id = ? AND item_id = ?', (new_count, cart_id, item_id))
    else:
        if count_change > 0:
            cursor.execute('INSERT INTO cart_items (cart_id, item_id, count) VALUES (?, ?, ?)', (cart_id, item_id, count_change))
        # If count_change is negative or zero and item doesn't exist, we can just do nothing or handle gracefully.

    conn.commit()
    conn.close()
    return '', 200

@app.route('/retrieve_cart', methods=['POST'])
def retrieve_cart():
    data = request.get_json()
    if not data or 'cart_id' not in data:
        return jsonify({'error': 'Invalid request'}), 400

    cart_id = data['cart_id']

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # Verify cart exists
    cursor.execute('SELECT cart_id FROM carts WHERE cart_id = ?', (cart_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({'error': 'Cart not found'}), 404

    cursor.execute('SELECT item_id, count FROM cart_items WHERE cart_id = ?', (cart_id,))
    rows = cursor.fetchall()
    conn.close()

    items = [{'item_id': row[0], 'count': row[1]} for row in rows]
    return jsonify({'items': items}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
