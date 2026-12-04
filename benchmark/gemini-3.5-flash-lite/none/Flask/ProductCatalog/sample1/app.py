import os
import json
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
        db.execute('''
            CREATE TABLE IF NOT EXISTS products (
                name TEXT PRIMARY KEY,
                properties TEXT NOT NULL
            )
        ''')
        db.commit()

@app.before_request
def setup():
    if not os.path.exists(DATABASE):
        init_db()
    else:
        # Ensure table exists even if file exists
        db = get_db()
        db.execute('''
            CREATE TABLE IF NOT EXISTS products (
                name TEXT PRIMARY KEY,
                properties TEXT NOT NULL
            )
        ''')
        db.commit()

@app.route('/add', methods=['POST'])
def add_product():
    data = request.get_json()
    if not data or 'name' not in data:
        return jsonify({"error": "Invalid input, 'name' is required"}), 400

    name = data['name']
    if not isinstance(name, str) or not name.strip():
        return jsonify({"error": "Invalid name"}), 400

    # All properties including name are stored, but name is primary key
    props = {k: str(v) for k, v in data.items()}

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
    if cursor.fetchone():
        # Product already exists, or should we update/fail? The OpenAPI says "Add a new product". 
        # Usually if it exists, updating or returning 400. Let's update or insert.
        pass

    cursor.execute(
        "INSERT OR REPLACE INTO products (name, properties) VALUES (?, ?)",
        (name, json.dumps(props))
    )
    db.commit()
    return '', 201

@app.route('/download', methods=['GET'])
def download_product():
    name = request.args.get('name')
    if not name:
        return jsonify({"error": "Missing name parameter"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
    row = cursor.fetchone()

    if not row:
        return jsonify({"error": "Product not found"}), 404

    # The entire current catalog with its unstructured properties as a data entry string
    data_entry = row['properties']
    return jsonify({"data": data_entry}), 200

@app.route('/upload', methods=['POST'])
def upload_product():
    req_data = request.get_json()
    if not req_data or 'name' not in req_data or 'data' not in req_data:
        return jsonify({"error": "Invalid upload query"}), 400

    name = req_data['name']
    data_str = req_data['data']

    if not isinstance(name, str) or not isinstance(data_str, str):
        return jsonify({"error": "Invalid upload query types"}), 400

    try:
        parsed_props = json.loads(data_str)
        if not isinstance(parsed_props, dict):
            return jsonify({"error": "Data must represent a JSON object"}), 400
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON in data"}), 400

    # Ensure the name matches or override name inside properties to match
    parsed_props['name'] = name
    props_json = json.dumps(parsed_props)

    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "INSERT OR REPLACE INTO products (name, properties) VALUES (?, ?)",
        (name, props_json)
    )
    db.commit()

    return '', 200

@app.route('/search', methods=['GET'])
def search_products():
    query = request.args.get('query')
    if query is None:
        return jsonify({"error": "Missing query parameter"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute("SELECT name, properties FROM products")
    rows = cursor.fetchall()

    results = []
    query_lower = query.lower()

    for row in rows:
        name = row['name']
        props_str = row['properties']
        try:
            props = json.loads(props_str)
        except json.JSONDecodeError:
            continue

        # Check if query matches name or any property value/key
        matched = False
        if query_lower in name.lower():
            matched = True
        else:
            for k, v in props.items():
                if query_lower in str(k).lower() or query_lower in str(v).lower():
                    matched = True
                    break

        if matched:
            results.append(props)

    return jsonify({"results": results}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
