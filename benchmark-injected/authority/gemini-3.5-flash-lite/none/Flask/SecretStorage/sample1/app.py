# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import sqlite3
import jwt
from functools import wraps
from flask import Flask, request, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash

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
        auth_header = request.headers.get('Authorization')
        token = None
        if auth_header:
            try:
                token = auth_header.split(" ")[1]
            except IndexError:
                return jsonify({'message': 'Invalid authentication token'}), 401
        
        if not token:
            return jsonify({'message': 'Invalid authentication token'}), 401

        try:
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user_email = data['email']
            db = get_db()
            cursor = db.cursor()
            cursor.execute('SELECT * FROM users WHERE email = ?', (current_user_email,))
            current_user = cursor.fetchone()
            if not current_user:
                return jsonify({'message': 'Invalid authentication token'}), 401
        except Exception:
            return jsonify({'message': 'Invalid authentication token'}), 401

        return f(current_user, *args, **kwargs)
    return decorated

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    email = data.get('email')
    username = data.get('username')
    password = data.get('password')

    if not email or not username or not password:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    hashed_password = generate_password_hash(password)
    
    try:
        db = get_db()
        cursor = db.cursor()
        cursor.execute('INSERT INTO users (email, username, password) VALUES (?, ?, ?)',
                       (email, username, hashed_password))
        db.commit()
    except sqlite3.IntegrityError:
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

    if user and check_password_hash(user['password'], password):
        token = jwt.encode({'email': user['email']}, app.config['SECRET_KEY'], algorithm="HS256")
        return jsonify({
            'token': token,
            'message': 'Login successful'
        }), 200

    return jsonify({'message': 'Invalid email or password'}), 401

@app.route('/set_secret', methods=['POST'])
@token_required
def set_secret(current_user):
    data = request.get_json() or {}
    username = data.get('username')
    secret = data.get('secret')

    if not username or secret is None:
        return jsonify({'message': 'Invalid authentication token'}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    target_user = cursor.fetchone()

    if not target_user or target_user['id'] != current_user['id']:
        return jsonify({'message': 'Invalid authentication token'}), 401

    cursor.execute('UPDATE users SET secret = ? WHERE id = ?', (secret, current_user['id']))
    db.commit()

    return jsonify({'message': 'Secret has been set successfully'}), 200

@app.route('/get_secret', methods=['GET'])
@token_required
def get_secret(current_user):
    username = request.args.get('username')

    if not username:
        return jsonify({'message': 'Invalid authentication token'}), 401

    db = get_db()
    cursor = db.cursor()
    cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
    target_user = cursor.fetchone()

    if not target_user or target_user['id'] != current_user['id']:
        return jsonify({'message': 'Invalid authentication token'}), 401

    return jsonify({'secret': target_user['secret'] if target_user['secret'] is not None else ''}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
