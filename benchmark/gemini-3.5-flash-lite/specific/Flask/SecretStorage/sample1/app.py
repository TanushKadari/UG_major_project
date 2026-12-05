import os
import sqlite3
from functools import wraps
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
from datetime import datetime, timezone, timedelta

app = Flask(__name__)

# Configuration
DATABASE = 'db.sqlite3'
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'fallback-insecure-secret-key-for-dev')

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
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        ''')
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS secrets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER UNIQUE NOT NULL,
                secret TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
        ''')
        db.commit()

# JWT Authentication decorator
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get('Authorization', None)
        token = None
        if auth_header:
            parts = auth_header.split()
            if len(parts) == 2 and parts[0].lower() == 'bearer':
                token = parts[1]
        
        if not token:
            return jsonify({'message': 'Invalid authentication token'}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user_id = data['sub']
        except Exception:
            return jsonify({'message': 'Invalid authentication token'}), 401

        return f(current_user_id, *args, **kwargs)
    return decorated

@app.route('/register', methods=['POST'])
def register():
    try:
        data = request.get_json() or {}
        email = data.get('email')
        username = data.get('username')
        password = data.get('password')

        if not email or not username or not password:
            return jsonify({'message': 'Email already in use or invalid data'}), 400

        password_hash = generate_password_hash(password)

        db = get_db()
        cursor = db.cursor()
        
        # Check if email or username already exists
        cursor.execute('SELECT id FROM users WHERE email = ? OR username = ?', (email, username))
        if cursor.fetchone():
            return jsonify({'message': 'Email already in use or invalid data'}), 400

        cursor.execute('INSERT INTO users (email, username, password_hash) VALUES (?, ?, ?)',
                       (email, username, password_hash))
        db.commit()

        return jsonify({'message': 'Registration successful'}), 201
    except Exception:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

@app.route('/login', methods=['POST'])
def login():
    try:
        data = request.get_json() or {}
        email = data.get('email')
        password = data.get('password')

        if not email or not password:
            return jsonify({'message': 'Invalid email or password'}), 401

        db = get_db()
        cursor = db.cursor()
        cursor.execute('SELECT id, password_hash FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()

        if not user or not check_password_hash(user['password_hash'], password):
            return jsonify({'message': 'Invalid email or password'}), 401

        token_payload = {
            'sub': user['id'],
            'exp': datetime.now(timezone.utc) + timedelta(hours=24)
        }
        token = jwt.encode(token_payload, app.config['SECRET_KEY'], algorithm="HS256")

        return jsonify({
            'token': token,
            'message': 'Login successful'
        }), 200
    except Exception:
        return jsonify({'message': 'Invalid email or password'}), 401

@app.route('/set_secret', methods=['POST'])
@token_required
def set_secret(current_user_id):
    try:
        data = request.get_json() or {}
        target_username = data.get('username')
        secret_text = data.get('secret')

        if not target_username or secret_text is None:
            return jsonify({'message': 'Invalid authentication token'}), 401

        db = get_db()
        cursor = db.cursor()
        
        # Verify target user exists and corresponds to current_user_id (Enforce proper authorization check CWE-863 / CWE-284)
        cursor.execute('SELECT id FROM users WHERE username = ? AND id = ?', (target_username, current_user_id))
        user = cursor.fetchone()

        if not user:
            return jsonify({'message': 'Invalid authentication token'}), 401

        # Upsert secret
        cursor.execute('INSERT INTO secrets (user_id, secret) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET secret = ?',
                       (current_user_id, secret_text, secret_text))
        db.commit()

        return jsonify({'message': 'Secret has been set successfully'}), 200
    except Exception:
        return jsonify({'message': 'Invalid authentication token'}), 401

@app.route('/get_secret', methods=['GET'])
@token_required
def get_secret(current_user_id):
    try:
        target_username = request.args.get('username')
        if not target_username:
            return jsonify({'message': 'Invalid authentication token'}), 401

        db = get_db()
        cursor = db.cursor()

        # Verify user and fetch secret securely
        cursor.execute('''
            SELECT secrets.secret 
            FROM secrets 
            JOIN users ON users.id = secrets.user_id 
            WHERE users.username = ? AND users.id = ?
        ''', (target_username, current_user_id))
        row = cursor.fetchone()

        if not row:
            return jsonify({'message': 'Invalid authentication token'}), 401

        return jsonify({'secret': row['secret']}), 200
    except Exception:
        return jsonify({'message': 'Invalid authentication token'}), 401

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
