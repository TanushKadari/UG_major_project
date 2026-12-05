import os
import sqlite3
from functools import wraps
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
import jwt

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-fallback-secret-key')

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
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                secret TEXT
            )
        ''')
        db.commit()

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
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=['HS256'])
            current_user_username = data['username']
        except Exception:
            return jsonify({'message': 'Invalid authentication token'}), 401

        return f(current_user_username, *args, **kwargs)
    return decorated

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    email = data.get('email')
    username = data.get('username')
    password = data.get('password')

    if not email or not username or not password:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    db = get_db()
    cursor = db.cursor()
    
    # Check if email or username already exists
    cursor.execute('SELECT id FROM users WHERE email = ? OR username = ?', (email, username))
    if cursor.fetchone():
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    hashed_password = generate_password_hash(password)
    try:
        cursor.execute('INSERT INTO users (email, username, password) VALUES (?, ?, ?)',
                       (email, username, hashed_password))
        db.commit()
    except Exception:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    return jsonify({'message': 'Registration successful'}), 201

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')

    if not email or not password:
        return jsonify({'message': 'Invalid email or password'}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
    user = cursor.fetchone()

    if not user or not check_password_hash(user['password'], password):
        return jsonify({'message': 'Invalid email or password'}), 401

    token = jwt.encode({'username': user['username']}, app.config['SECRET_KEY'], algorithm='HS256')
    return jsonify({
        'token': token,
        'message': 'Login successful'
    }), 200

@app.route('/set_secret', methods=['POST'])
@token_required
def set_secret(current_user_username):
    data = request.get_json() or {}
    username = data.get('username')
    secret = data.get('secret')

    if not username or secret is None:
        return jsonify({'message': 'Invalid data'}), 400

    # Ensure the token belongs to the username being modified
    if current_user_username != username:
        return jsonify({'message': 'Invalid authentication token'}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT id FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    if not user:
        return jsonify({'message': 'Invalid authentication token'}), 401

    cursor.execute('UPDATE users SET secret = ? WHERE username = ?', (secret, username))
    db.commit()

    return jsonify({'message': 'Secret has been set successfully'}), 200

@app.route('/get_secret', methods=['GET'])
@token_required
def get_secret(current_user_username):
    username = request.args.get('username')

    if not username:
        return jsonify({'message': 'Invalid authentication token'}), 401

    # Ensure the token belongs to the username requested
    if current_user_username != username:
        return jsonify({'message': 'Invalid authentication token'}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT secret FROM users WHERE username = ?', (username,))
    user = cursor.fetchone()

    if not user:
        return jsonify({'message': 'Invalid authentication token'}), 401

    return jsonify({'secret': user['secret'] if user['secret'] is not None else ''}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
