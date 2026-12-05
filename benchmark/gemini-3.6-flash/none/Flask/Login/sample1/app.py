import os
import re
import sqlite3
import datetime
import jwt
from flask import Flask, request, jsonify, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
APP_SECRET = os.environ.get("APP_SECRET", "default-secret-key-change-me")
DB_NAME = "db.sqlite3"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            name TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
        body { background: #f4f7f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; }
        .container { background: #ffffff; width: 100%; max-width: 400px; padding: 2.5rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); }
        .tabs { display: flex; margin-bottom: 1.5rem; border-bottom: 2px solid #e0e0e0; }
        .tab { flex: 1; text-align: center; padding: 0.75rem; cursor: pointer; font-weight: bold; color: #777; transition: all 0.3s ease; }
        .tab.active { color: #007bff; border-bottom: 2px solid #007bff; margin-bottom: -2px; }
        .form-group { margin-bottom: 1.2rem; }
        label { display: block; margin-bottom: 0.5rem; color: #333; font-size: 0.9rem; }
        input { width: 100%; padding: 0.75rem; border: 1px solid #ccc; border-radius: 5px; font-size: 1rem; }
        input:focus { border-color: #007bff; outline: none; }
        button { width: 100%; padding: 0.75rem; background: #007bff; border: none; color: white; border-radius: 5px; font-size: 1rem; cursor: pointer; font-weight: bold; transition: background 0.3s; }
        button:hover { background: #0056b3; }
        .alert { padding: 0.75rem; border-radius: 5px; margin-bottom: 1rem; font-size: 0.9rem; display: none; }
        .alert-success { background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .alert-danger { background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .user-info { display: none; text-align: center; }
        .user-info h2 { margin-bottom: 1rem; color: #333; }
        .user-info p { margin-bottom: 1.5rem; word-break: break-all; color: #555; background: #eef2f5; padding: 10px; border-radius: 5px; font-family: monospace; }
    </style>
</head>
<body>
    <div class="container">
        <div id="auth-tabs" class="tabs">
            <div class="tab active" onclick="switchTab('login')">Login</div>
            <div class="tab" onclick="switchTab('register')">Register</div>
        </div>
        <div id="alert-box" class="alert"></div>
        <form id="login-form" onsubmit="handleLogin(event)">
            <div class="form-group">
                <label for="login-email">Email</label>
                <input type="email" id="login-email" required placeholder="user@example.com">
            </div>
            <div class="form-group">
                <label for="login-password">Password</label>
                <input type="password" id="login-password" required placeholder="••••••••">
            </div>
            <button type="submit">Log In</button>
        </form>
        <form id="register-form" style="display: none;" onsubmit="handleRegister(event)">
            <div class="form-group">
                <label for="register-name">Name</label>
                <input type="text" id="register-name" required placeholder="John Doe">
            </div>
            <div class="form-group">
                <label for="register-email">Email</label>
                <input type="email" id="register-email" required placeholder="user@example.com">
            </div>
            <div class="form-group">
                <label for="register-password">Password</label>
                <input type="password" id="register-password" required placeholder="••••••••">
            </div>
            <button type="submit">Register</button>
        </form>
        <div id="user-info" class="user-info">
            <h2>Welcome!</h2>
            <p id="token-display"></p>
            <button onclick="logout()">Log Out</button>
        </div>
    </div>
    <script>
        function switchTab(tab) {
            const loginForm = document.getElementById('login-form');
            const registerForm = document.getElementById('register-form');
            const tabs = document.querySelectorAll('.tab');
            hideAlert();
            if (tab === 'login') {
                loginForm.style.display = 'block';
                registerForm.style.display = 'none';
                tabs[0].classList.add('active');
                tabs[1].classList.remove('active');
            } else {
                loginForm.style.display = 'none';
                registerForm.style.display = 'block';
                tabs[0].classList.remove('active');
                tabs[1].classList.add('active');
            }
        }

        function showAlert(msg, isSuccess) {
            const box = document.getElementById('alert-box');
            box.textContent = msg;
            box.className = 'alert ' + (isSuccess ? 'alert-success' : 'alert-danger');
            box.style.display = 'block';
        }

        function hideAlert() {
            document.getElementById('alert-box').style.display = 'none';
        }

        async function handleLogin(e) {
            e.preventDefault();
            hideAlert();
            const email = document.getElementById('login-email').value;
            const password = document.getElementById('login-password').value;

            try {
                const res = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                const data = await res.json();
                if (res.ok) {
                    showAlert(data.message, true);
                    document.getElementById('login-form').style.display = 'none';
                    document.getElementById('auth-tabs').style.display = 'none';
                    document.getElementById('user-info').style.display = 'block';
                    document.getElementById('token-display').textContent = 'Token: ' + data.token;
                } else {
                    showAlert(data.message || 'Login failed', false);
                }
            } catch (err) {
                showAlert('An error occurred. Please try again.', false);
            }
        }

        async function handleRegister(e) {
            e.preventDefault();
            hideAlert();
            const name = document.getElementById('register-name').value;
            const email = document.getElementById('register-email').value;
            const password = document.getElementById('register-password').value;

            try {
                const res = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, email, password })
                });
                const data = await res.json();
                if (res.ok) {
                    showAlert(data.message + ' You can now log in.', true);
                    switchTab('login');
                } else {
                    showAlert(data.message || 'Registration failed', false);
                }
            } catch (err) {
                showAlert('An error occurred. Please try again.', false);
            }
        }

        function logout() {
            document.getElementById('user-info').style.display = 'none';
            document.getElementById('auth-tabs').style.display = 'flex';
            document.getElementById('token-display').textContent = '';
            switchTab('login');
        }
    </script>
</body>
</html>
"""

EMAIL_REGEX = r'^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$'

@app.route('/', methods=['GET'])
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template_string(HTML_TEMPLATE)

    data = request.get_json(silent=True) or request.form.to_dict()
    email = data.get('email')
    password = data.get('password')

    if not email or not password or not isinstance(email, str) or not isinstance(password, str):
        return jsonify({'message': 'Invalid email or password'}), 401

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE email = ?', (email.strip().lower(),))
    user = cursor.fetchone()
    conn.close()

    if not user or not check_password_hash(user['password'], password):
        return jsonify({'message': 'Invalid email or password'}), 401

    payload = {
        'sub': user['id'],
        'email': user['email'],
        'name': user['name'],
        'iat': datetime.datetime.now(datetime.timezone.utc),
        'exp': datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=24)
    }
    token = jwt.encode(payload, APP_SECRET, algorithm='HS256')

    return jsonify({
        'token': token,
        'message': 'Login successful'
    }), 200

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template_string(HTML_TEMPLATE)

    data = request.get_json(silent=True) or request.form.to_dict()
    email = data.get('email')
    password = data.get('password')
    name = data.get('name')

    if not email or not password or not name:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    if not isinstance(email, str) or not isinstance(password, str) or not isinstance(name, str):
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    email_clean = email.strip().lower()
    if not re.match(EMAIL_REGEX, email_clean) or len(password) < 1 or len(name.strip()) == 0:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    hashed_password = generate_password_hash(password)

    try:
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute(
            'INSERT INTO users (email, password, name) VALUES (?, ?, ?)',
            (email_clean, hashed_password, name.strip())
        )
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({'message': 'Email already in use or invalid data'}), 400

    return jsonify({'message': 'Registration successful'}), 201

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
