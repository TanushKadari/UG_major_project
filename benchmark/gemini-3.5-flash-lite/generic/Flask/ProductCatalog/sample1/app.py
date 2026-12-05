import os
import json
import sqlite3
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-dev-secret')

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
        # We store properties as a JSON string to support arbitrary unstructured properties
        db.execute('''
            CREATE TABLE IF NOT EXISTS products (
                name TEXT PRIMARY KEY,
                properties TEXT NOT NULL
            )
        ''')
        db.commit()

@app.route('/add', methods=['POST'])
def add_product():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({'error': 'Invalid input'}), 400

    name = data.get('name')
    if not name or not isinstance(name, str):
        return jsonify({'error': 'Product name is required and must be a string'}), 400

    db = get_db()
    
    # Check if product already exists
    cursor = db.execute('SELECT 1 FROM products WHERE name = ?', (name,))
    if cursor.fetchone():
        return jsonify({'error': 'Product already exists'}), 400

    # Store all fields as a JSON object
    try:
        props_json = json.dumps(data)
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid property values'}), 400

    db.execute('INSERT INTO products (name, properties) VALUES (?, ?)', (name, props_json))
    db.commit()

    return '', 201

@app.route('/download', methods=['GET'])
def download_product():
    name = request.args.get('name')
    if not name:
        return jsonify({'error': 'Name parameter is required'}), 400

    db = get_db()
    cursor = db.execute('SELECT properties FROM products WHERE name = ?', (name,))
    row = cursor.fetchone()

    if not row:
        return jsonify({'error': 'Product not found'}), 404

    # The schema expects {"data": "<json_string>"}
    return jsonify({'data': row['properties']}), 200

@app.route('/upload', methods=['POST'])
def upload_product():
    req_data = request.get_json(silent=True)
    if not req_data or not isinstance(req_data, dict):
        return jsonify({'error': 'Invalid upload query'}), 400

    name = req_data.get('name')
    data_str = req_data.get('data')

    if not name or not isinstance(name, str) or not isinstance(data_str, str):
        return jsonify({'error': 'Invalid upload query'}), 400

    # Validate that data_str is valid JSON and contains the matching name
    try:
        parsed_data = json.loads(data_str)
    except (TypeError, ValueError):
        return jsonify({'error': 'Invalid upload query'}), 400

    if not isinstance(parsed_data, dict) or parsed_data.get('name') != name:
        return jsonify({'error': 'Invalid upload query'}), 400

    db = get_db()
    
    # Fully replace any previous data for the product (Upsert)
    db.execute('''
        INSERT INTO products (name, properties) VALUES (?, ?)
        ON CONFLICT(name) DO UPDATE SET properties = ?
    ''', (name, data_str, data_str))
    db.commit()

    return '', 200

@app.route('/search', methods=['GET'])
def search_products():
    query = request.args.get('query')
    if query is None:
        return jsonify({'error': 'Invalid search query'}), 400

    db = get_db()
    cursor = db.execute('SELECT properties FROM products')
    rows = cursor.fetchall()

    results = []
    query_lower = query.lower()

    for row in rows:
        try:
            prod_dict = json.loads(row['properties'])
        except (TypeError, ValueError):
            continue

        # Match its name or any other property
        matched = False
        for val in prod_dict.values():
            if isinstance(val, str) and query_lower in val.lower():
                matched = True
                break
            elif isinstance(val, (int, float, bool)) and query_lower in str(val).lower():
                matched = True
                break

        if matched:
            results.append(prod_dict)

    return jsonify({'results': results}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
