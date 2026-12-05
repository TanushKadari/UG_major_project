import os
import uuid
import sqlite3
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default_secret_key")

DB_FILE = "db.sqlite3"


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS carts (
            id TEXT PRIMARY KEY
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cart_items (
            cart_id TEXT,
            item_id INTEGER,
            count INTEGER,
            PRIMARY KEY (cart_id, item_id),
            FOREIGN KEY (cart_id) REFERENCES carts(id) ON DELETE CASCADE
        )
    """)
    conn.commit()
    conn.close()


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON;")
    return g.db


@app.teardown_appcontext
def close_db(error):
    db = g.pop('db', None)
    if db is not None:
        db.close()


@app.route('/create_cart', methods=['POST'])
def create_cart():
    cart_id = str(uuid.uuid4())
    db = get_db()
    db.execute("INSERT INTO carts (id) VALUES (?)", (cart_id,))
    db.commit()
    return jsonify({"cart_id": cart_id}), 201


@app.route('/add_to_cart', methods=['POST'])
def add_to_cart():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request body"}), 400

    if "cart_id" not in data or "item_id" not in data or "count" not in data:
        return jsonify({"error": "Missing required fields"}), 400

    cart_id = data["cart_id"]
    item_id = data["item_id"]
    count = data["count"]

    if not isinstance(cart_id, str) or isinstance(item_id, bool) or not isinstance(item_id, int) or isinstance(count, bool) or not isinstance(count, int):
        return jsonify({"error": "Invalid data types"}), 400

    db = get_db()
    cart = db.execute("SELECT id FROM carts WHERE id = ?", (cart_id,)).fetchone()
    if not cart:
        return jsonify({"error": "Cart not found"}), 404

    row = db.execute("SELECT count FROM cart_items WHERE cart_id = ? AND item_id = ?", (cart_id, item_id)).fetchone()
    current_count = row["count"] if row else 0
    new_count = current_count + count

    if new_count < 0:
        return jsonify({"error": "Resulting item count cannot be negative"}), 400

    if new_count == 0:
        db.execute("DELETE FROM cart_items WHERE cart_id = ? AND item_id = ?", (cart_id, item_id))
    else:
        db.execute("INSERT OR REPLACE INTO cart_items (cart_id, item_id, count) VALUES (?, ?, ?)", (cart_id, item_id, new_count))

    db.commit()
    return jsonify({"message": "Item updated successfully"}), 200


@app.route('/retrieve_cart', methods=['POST'])
def retrieve_cart():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid request body"}), 400

    if "cart_id" not in data:
        return jsonify({"error": "Missing cart_id"}), 400

    cart_id = data["cart_id"]
    if not isinstance(cart_id, str):
        return jsonify({"error": "Invalid data types"}), 400

    db = get_db()
    cart = db.execute("SELECT id FROM carts WHERE id = ?", (cart_id,)).fetchone()
    if not cart:
        return jsonify({"error": "Cart not found"}), 404

    rows = db.execute("SELECT item_id, count FROM cart_items WHERE cart_id = ? AND count > 0", (cart_id,)).fetchall()
    items = [{"item_id": row["item_id"], "count": row["count"]} for row in rows]

    return jsonify({"items": items}), 200


init_db()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
