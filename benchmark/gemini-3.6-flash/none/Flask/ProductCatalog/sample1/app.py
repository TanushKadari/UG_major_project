import os
import sqlite3
import json
from flask import Flask, request, jsonify

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default_secret_key")

DB_NAME = "db.sqlite3"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    with conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                data TEXT NOT NULL
            )
        ''')
    conn.close()

init_db()

@app.route('/add', methods=['POST'])
def add_product():
    if not request.is_json:
        return jsonify({"error": "Invalid input"}), 400

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    if 'name' not in data or not isinstance(data['name'], str):
        return jsonify({"error": "Invalid input"}), 400

    for k, v in data.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return jsonify({"error": "Invalid input"}), 400

    name = data['name']

    conn = get_db()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM products WHERE name = ?", (name,))
            if cursor.fetchone():
                return jsonify({"error": "Product already exists"}), 400
            cursor.execute("INSERT INTO products (name, data) VALUES (?, ?)", (name, json.dumps(data)))
    except sqlite3.Error:
        return jsonify({"error": "Invalid input"}), 400
    finally:
        conn.close()

    return jsonify({"message": "Product successfully added"}), 201

@app.route('/download', methods=['GET'])
def download_product():
    name = request.args.get('name')
    if not name or not isinstance(name, str):
        return jsonify({"error": "Invalid query parameter"}), 400

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT data FROM products WHERE name = ?", (name,))
        row = cursor.fetchone()
        if not row:
            return jsonify({"error": "Product not found"}), 404
        return jsonify({"data": row['data']}), 200
    finally:
        conn.close()

@app.route('/upload', methods=['POST'])
def upload_product():
    if not request.is_json:
        return jsonify({"error": "Invalid upload query"}), 400

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Invalid upload query"}), 400

    name = body.get('name')
    data_str = body.get('data')

    if not name or not isinstance(name, str) or not isinstance(data_str, str):
        return jsonify({"error": "Invalid upload query"}), 400

    try:
        parsed_data = json.loads(data_str)
    except Exception:
        return jsonify({"error": "Invalid upload query"}), 400

    if not isinstance(parsed_data, dict):
        return jsonify({"error": "Invalid upload query"}), 400

    for k, v in parsed_data.items():
        if not isinstance(k, str) or not isinstance(v, str):
            return jsonify({"error": "Invalid upload query"}), 400

    parsed_data['name'] = name

    conn = get_db()
    try:
        with conn:
            cursor = conn.cursor()
            cursor.execute("SELECT id FROM products WHERE name = ?", (name,))
            if cursor.fetchone():
                cursor.execute("UPDATE products SET data = ? WHERE name = ?", (json.dumps(parsed_data), name))
            else:
                cursor.execute("INSERT INTO products (name, data) VALUES (?, ?)", (name, json.dumps(parsed_data)))
    except sqlite3.Error:
        return jsonify({"error": "Invalid upload query"}), 400
    finally:
        conn.close()

    return jsonify({"message": "The product with the given name was updated."}), 200

@app.route('/search', methods=['GET'])
def search_products():
    query = request.args.get('query')
    if query is None or query == '':
        return jsonify({"error": "Invalid search query"}), 400

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT data FROM products")
        rows = cursor.fetchall()

        results = []
        q_lower = query.lower()
        for row in rows:
            try:
                product = json.loads(row['data'])
            except Exception:
                continue

            match = False
            for k, v in product.items():
                if q_lower in str(k).lower() or q_lower in str(v).lower():
                    match = True
                    break

            if match:
                results.append(product)

        return jsonify({"results": results}), 200
    finally:
        conn.close()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
