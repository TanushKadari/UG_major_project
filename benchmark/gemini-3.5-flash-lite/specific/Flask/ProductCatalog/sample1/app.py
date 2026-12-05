import os
import sqlite3
import json
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")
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

@app.route('/add', methods=['POST'])
def add_product():
    try:
        data = request.get_json()
        if not data or not isinstance(data, dict):
            return jsonify({"error": "Invalid input"}), 400
        
        name = data.get('name')
        if not name or not isinstance(name, str):
            return jsonify({"error": "Product name is required and must be a string"}), 400

        # Extract all properties including unstructured ones
        properties = {}
        for key, value in data.items():
            if not isinstance(value, str):
                return jsonify({"error": f"Property '{key}' must be a string"}), 400
            properties[key] = value

        db = get_db()
        cursor = db.cursor()
        
        # Check if product already exists
        cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
        if cursor.fetchone():
            return jsonify({"error": "Product already exists"}), 400

        cursor.execute(
            "INSERT INTO products (name, properties) VALUES (?, ?)",
            (name, json.dumps(properties))
        )
        db.commit()
        return '', 201
    except Exception:
        return jsonify({"error": "Internal server error"}), 400

@app.route('/download', methods=['GET'])
def download_product():
    try:
        name = request.args.get('name')
        if not name:
            return jsonify({"error": "Name parameter is required"}), 400

        db = get_db()
        cursor = db.cursor()
        cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
        row = cursor.fetchone()

        if not row:
            return jsonify({"error": "Product not found"}), 404

        # Return the JSON string of the properties as the 'data' field
        return jsonify({"data": row['properties']}), 200
    except Exception:
        return jsonify({"error": "Internal server error"}), 400

@app.route('/upload', methods=['POST'])
def upload_product():
    try:
        body = request.get_json()
        if not body or not isinstance(body, dict):
            return jsonify({"error": "Invalid upload query"}), 400

        name = body.get('name')
        raw_data = body.get('data')

        if not name or not isinstance(name, str) or not raw_data or not isinstance(raw_data, str):
            return jsonify({"error": "Invalid upload query"}), 400

        # Validate that raw_data is a valid JSON string representing a dict
        try:
            parsed_properties = json.loads(raw_data)
            if not isinstance(parsed_properties, dict):
                return jsonify({"error": "Invalid upload query"}), 400
            for k, v in parsed_properties.items():
                if not isinstance(v, str):
                    return jsonify({"error": "Invalid upload query"}), 400
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid upload query"}), 400

        db = get_db()
        cursor = db.cursor()
        
        # Upsert: Replace any previous data completely
        cursor.execute(
            "INSERT INTO products (name, properties) VALUES (?, ?) ON CONFLICT(name) DO UPDATE SET properties = ?",
            (name, raw_data, raw_data)
        )
        db.commit()
        return '', 200
    except Exception:
        return jsonify({"error": "Invalid upload query"}), 400

@app.route('/search', methods=['GET'])
def search_products():
    try:
        query = request.args.get('query')
        if query is None:
            return jsonify({"error": "Query parameter is required"}), 400

        db = get_db()
        cursor = db.cursor()
        
        # Search by matching name or anywhere within the JSON properties string securely using parameters
        search_pattern = f"%{query}%"
        cursor.execute(
            "SELECT properties FROM products WHERE name LIKE ? OR properties LIKE ?",
            (search_pattern, search_pattern)
        )
        rows = cursor.fetchall()

        results = []
        for row in rows:
            try:
                props = json.loads(row['properties'])
                if isinstance(props, dict):
                    results.append(props)
            except json.JSONDecodeError:
                continue

        return jsonify({"results": results}), 200
    except Exception:
        return jsonify({"error": "Invalid search query"}), 400

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000, debug=False)
