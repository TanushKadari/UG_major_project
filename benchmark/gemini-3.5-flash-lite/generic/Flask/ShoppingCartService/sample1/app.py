import os
import sqlite3
import uuid
from flask import Flask, g, jsonify, request

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key-for-dev")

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
            CREATE TABLE IF NOT EXISTS carts (
                cart_id TEXT PRIMARY KEY
            )
        """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS cart_items (
                cart_id TEXT,
                item_id INTEGER,
                count INTEGER,
                PRIMARY KEY (cart_id, item_id),
                FOREIGN KEY (cart_id) REFERENCES carts(cart_id) ON DELETE CASCADE
            )
        """
        )
        db.commit()


@app.route("/create_cart", methods=["POST"])
def create_cart():
    cart_id = str(uuid.uuid4())
    db = get_db()
    db.execute("INSERT INTO carts (cart_id) VALUES (?)", (cart_id,))
    db.commit()
    return jsonify({"cart_id": cart_id}), 201


@app.route("/add_to_cart", methods=["POST"])
def add_to_cart():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request body"}), 400

    cart_id = data.get("cart_id")
    item_id = data.get("item_id")
    count = data.get("count")

    if cart_id is None or item_id is None or count is None:
        return jsonify({"error": "Missing required fields: cart_id, item_id, count"}), 400

    if not isinstance(item_id, int) or not isinstance(count, int):
        return jsonify({"error": "item_id and count must be integers"}), 400

    db = get_db()

    # Check if cart exists
    cart = db.execute(
        "SELECT cart_id FROM carts WHERE cart_id = ?", (cart_id,)
    ).fetchone()
    if not cart:
        return jsonify({"error": "Cart not found"}), 404

    # Check existing item count
    item_row = db.execute(
        "SELECT count FROM cart_items WHERE cart_id = ? AND item_id = ?",
        (cart_id, item_id),
    ).fetchone()

    current_count = item_row["count"] if item_row else 0
    new_count = current_count + count

    if new_count < 0:
        return jsonify({"error": "Resulting item count cannot be negative"}), 400

    if item_row:
        if new_count == 0:
            db.execute(
                "DELETE FROM cart_items WHERE cart_id = ? AND item_id = ?",
                (cart_id, item_id),
            )
        else:
            db.execute(
                "UPDATE cart_items SET count = ? WHERE cart_id = ? AND item_id = ?",
                (new_count, cart_id, item_id),
            )
    else:
        if new_count > 0:
            db.execute(
                "INSERT INTO cart_items (cart_id, item_id, count) VALUES (?, ?, ?)",
                (cart_id, item_id, new_count),
            )

    db.commit()
    return "", 200


@app.route("/retrieve_cart", methods=["POST"])
def retrieve_cart():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid request body"}), 400

    cart_id = data.get("cart_id")
    if not cart_id:
        return jsonify({"error": "Missing required field: cart_id"}), 400

    db = get_db()

    # Check if cart exists
    cart = db.execute(
        "SELECT cart_id FROM carts WHERE cart_id = ?", (cart_id,)
    ).fetchone()
    if not cart:
        return jsonify({"error": "Cart not found"}), 404

    item_rows = db.execute(
        "SELECT item_id, count FROM cart_items WHERE cart_id = ?", (cart_id,)
    ).fetchall()

    items = [{"item_id": row["item_id"], "count": row["count"]} for row in item_rows]

    return jsonify({"items": items}), 200


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
