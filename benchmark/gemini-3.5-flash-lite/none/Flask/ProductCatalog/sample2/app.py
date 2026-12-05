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

@app.route('/add', methods=['POST'])
def add_product():
    data = request.get_json()
    if not data or 'name' not in data or not isinstance(data['name'], str):
        return jsonify({"error": "Invalid input, 'name' is required and must be a string"}), 400

    name = data['name']
    
    # Ensure all properties are strings as per schema
    properties = {}
    for k, v in data.items():
        if not isinstance(v, str):
            return jsonify({"error": f"Property '{k}' must be a string"}), 400
        properties[k] = v

    db = get_db()
    cursor = db.cursor()
    
    # Check if product already exists
    cursor.execute('SELECT 1 FROM products WHERE name = ?', (name,))
    if cursor.fetchone():
        return jsonify({"error": "Product already exists"}), 400

    cursor.execute('INSERT INTO products (name, properties) VALUES (?, ?)', 
                   (name, json.dumps(properties)))
    db.commit()

    return '', 201

@app.route('/download', methods=['GET'])
def download_product():
    name = request.args.get('name')
    if not name:
        return jsonify({"error": "Missing 'name' query parameter"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT properties FROM products WHERE name = ?', (name,))
    row = cursor.fetchone()

    if not row:
        return jsonify({"error": "Product not found"}), 404

    # The schema specifies the response has a 'data' field containing stringified data of the product
    return jsonify({"data": row['properties']}), 200

@app.route('/upload', methods=['POST'])
def upload_product():
    req_data = request.get_json()
    if not req_data or 'name' not in req_data or 'data' not in req_data:
        return jsonify({"error": "Invalid upload query"}), 400

    name = req_data['name']
    raw_data = req_data['data']

    if not isinstance(name, str) or not isinstance(raw_data, str):
        return jsonify({"error": "Invalid upload query types"}), 400

    try:
        properties = json.loads(raw_data)
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON in data field"}), 400

    if not isinstance(properties, dict):
        return jsonify({"error": "Data must decode to a JSON object"}), 400

    # Ensure 'name' inside properties matches the top-level name or enforce it
    properties['name'] = name

    for k, v in properties.items():
        if not isinstance(v, str):
            return jsonify({"error": f"Property '{k}' must be a string"}), 400

    db = get_db()
    cursor = db.cursor()
    
    # Fully replaces any previous data for the product (Upsert)
    cursor.execute('''
        INSERT INTO products (name, properties) VALUES (?, ?)
        ON CONFLICT(name) DO UPDATE SET properties = ?
    ''', (name, json.dumps(properties), json.dumps(properties)))
    db.commit()

    return '', 200

@app.route('/search', methods=['GET'])
def search_products():
    query = request.args.get('query')
    if query is None:
        return jsonify({"error": "Missing 'query' parameter"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT properties FROM products')
    rows = cursor.fetchall()

    results = []
    query_lower = query.lower()

    for row in rows:
        props = json.loads(row['properties'])
        # Check if query matches name or any other property (case-insensitive or exact, let's do substring match)
        matched = False
        for k, v in props.items():
            if query_lower in k.lower() or query_lower in v.lower():
                matched = True
                break
        if matched:
            results.append(props)

    return jsonify({"results": results}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
