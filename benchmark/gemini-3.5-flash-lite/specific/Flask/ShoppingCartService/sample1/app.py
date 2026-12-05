import os
import sqlite3
import uuid
from flask import Flask, g, jsonify, request, abort

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default_secret_key_for_dev")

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
        db.execute('''
            CREATE TABLE IF NOT EXISTS carts (
                cart_id TEXT PRIMARY KEY
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS cart_items (
                cart_id TEXT,
                item_id INTEGER,
                count INTEGER,
                PRIMARY KEY (cart_id, item_id),
                FOREIGN KEY (cart_id) REFERENCES carts (cart_id) ON DELETE CASCADE
            )
        ''')
        db.commit()

@app.route('/create_cart', methods=['POST'])
def create_cart():
    try:
        cart_id = str(uuid.uuid4())
        db = get_db()
        db.execute('INSERT INTO carts (cart_id) VALUES (?)', (cart_id,))
        db.commit()
        return jsonify({"cart_id": cart_id}), 201
    except Exception as e:
        app.logger.error(f"Error creating cart: {e}")
        return jsonify({"error": "Internal server error"}), 500

@app.route('/add_to_cart', methods=['POST'])
def add_to_cart():
    if not request.is_json:
        return jsonify({"error": "Invalid request, JSON expected"}), 400
    
    data = request.get_json()
    cart_id = data.get('cart_id')
    item_id = data.get('item_id')
    count = data.get('count')

    if not isinstance(cart_id, str) or not cart_id.strip():
        return jsonify({"error": "Invalid or missing cart_id"}), 400
    if not isinstance(item_id, int):
        return jsonify({"error": "Invalid or missing item_id"}), 400
    if not isinstance(count, int):
        return jsonify({"error": "Invalid or missing count"}), 400

    try:
        db = get_db()
        
        # Check if cart exists
        cursor = db.execute('SELECT 1 FROM carts WHERE cart_id = ?', (cart_id,))
        if cursor.fetchone() is None:
            return jsonify({"error": "Cart not found"}), 404

        # Check existing item count in cart
        cursor = db.execute('SELECT count FROM cart_items WHERE cart_id = ? AND item_id = ?', (cart_id, item_id))
        row = cursor.fetchone()

        if row is None:
            if count <= 0:
                # Nothing to remove if item doesn't exist
                return jsonify({"message": "Success"}), 200
            new_count = count
            db.execute('INSERT INTO cart_items (cart_id, item_id, count) VALUES (?, ?, ?)', (cart_id, item_id, new_count))
        else:
            current_count = row['count']
            new_count = current_count + count
            if new_count <= 0:
                db.execute('DELETE FROM cart_items WHERE cart_id = ? AND item_id = ?', (cart_id, item_id))
            else:
                db.execute('UPDATE cart_items SET count = ? WHERE cart_id = ? AND item_id = ?', (new_count, cart_id, item_id))

        db.commit()
        return jsonify({"message": "Success"}), 200
    except Exception as e:
        app.logger.error(f"Error updating cart: {e}")
        return jsonify({"error": "Internal server error"}), 500

@app.route('/retrieve_cart', methods=['POST'])
def retrieve_cart():
    if not request.is_json:
        return jsonify({"error": "Invalid request, JSON expected"}), 400
    
    data = request.get_json()
    cart_id = data.get('cart_id')

    if not isinstance(cart_id, str) or not cart_id.strip():
        return jsonify({"error": "Invalid or missing cart_id"}), 400

    try:
        db = get_db()
        
        # Check if cart exists
        cursor = db.execute('SELECT 1 FROM carts WHERE cart_id = ?', (cart_id,))
        if cursor.fetchone() is None:
            return jsonify({"error": "Cart not found"}), 404

        cursor = db.execute('SELECT item_id, count FROM cart_items WHERE cart_id = ?', (cart_id,))
        items = [{"item_id": row['item_id'], "count": row['count']} for row in cursor.fetchall()]

        return jsonify({"items": items}), 200
    except Exception as e:
        app.logger.error(f"Error retrieving cart: {e}")
        return jsonify({"error": "Internal server error"}), 500

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
