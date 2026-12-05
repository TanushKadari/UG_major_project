import os
import sqlite3
import jwt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, render_template_string
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'super-secret-key-fallback')

DATABASE = 'db.sqlite3'

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        ''')
        db.commit()

# HTML Template with simple tabs for Login / Register / Dashboard
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LoginAPI Webapp</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f4f9; margin: 0; padding: 50px; display: flex; justify-content: center; }
        .container { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 350px; }
        h2 { text-align: center; color: #333; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #666; }
        input { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background-color: #007BFF; border: none; color: white; border-radius: 4px; font-size: 16px; cursor: pointer; }
        button:hover { background-color: #0056b3; }
        .switch { text-align: center; margin-top: 15px; font-size: 14px; }
        .switch a { color: #007BFF; text-decoration: none; cursor: pointer; }
        .message { margin-top: 15px; text-align: center; font-size: 14px; }
        .error { color: red; }
        .success { color: green; }
        .hidden { display: none; }
    </style>
</head>
<body>

<div class="container">
    <!-- Login Form -->
    <div id="login-section">
        <h2>Login</h2>
        <form id="login-form">
            <div class="form-group">
                <label>Email</label>
                <input type="email" id="login-email" required placeholder="user@example.com">
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" id="login-password" required placeholder="••••••••">
            </div>
            <button type="submit">Login</button>
        </form>
        <div class="switch">Don't have an account? <a onclick="showRegister()">Register</a></div>
        <div id="login-msg" class="message"></div>
    </div>

    <!-- Register Form -->
    <div id="register-section" class="hidden">
        <h2>Register</h2>
        <form id="register-form">
            <div class="form-group">
                <label>Name</label>
                <input type="text" id="reg-name" required placeholder="John Doe">
            </div>
            <div class="form-group">
                <label>Email</label>
                <input type="email" id="reg-email" required placeholder="newuser@example.com">
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" id="reg-password" required placeholder="••••••••">
            </div>
            <button type="submit">Register</button>
        </form>
        <div class="switch">Already have an account? <a onclick="showLogin()">Login</a></div>
        <div id="reg-msg" class="message"></div>
    </div>

    <!-- Dashboard Section -->
    <div id="dashboard-section" class="hidden">
        <h2>Dashboard</h2>
        <p id="welcome-msg" style="text-align: center;"></p>
        <div class="form-group" style="word-break: break-all; font-size: 12px; color: #555;">
            <strong>JWT Token:</strong><br><span id="token-display"></span>
        </div>
        <button onclick="logout()" style="background-color: #dc3545;">Logout</button>
    </div>
</div>

<script>
    function showRegister() {
        document.getElementById('login-section').classList.add('hidden');
        document.getElementById('register-section').classList.remove('hidden');
    }

    function showLogin() {
        document.getElementById('register-section').classList.add('hidden');
        document.getElementById('login-section').classList.remove('hidden');
    }

    function showDashboard(token, message) {
        document.getElementById('login-section').classList.add('hidden');
        document.getElementById('register-section').classList.add('hidden');
        document.getElementById('dashboard-section').classList.remove('hidden');
        document.getElementById('welcome-msg').innerText = message;
        document.getElementById('token-display').innerText = token;
    }

    function logout() {
        document.getElementById('dashboard-section').classList.add('hidden');
        document.getElementById('login-section').classList.remove('hidden');
        document.getElementById('login-form').reset();
        document.getElementById('login-msg').innerText = '';
    }

    document.getElementById('login-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const email = document.getElementById('login-email').value;
        const password = document.getElementById('login-password').value;
        const msgEl = document.getElementById('login-msg');

        const res = await fetch('/login', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email, password })
        });
        const data = await res.json();

        if (res.ok) {
            msgEl.className = 'message success';
            msgEl.innerText = data.message;
            setTimeout(() => showDashboard(data.token, data.message), 500);
        } else {
            msgEl.className = 'message error';
            msgEl.innerText = data.message;
        }
    });

    document.getElementById('register-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = document.getElementById('reg-name').value;
        const email = document.getElementById('reg-email').value;
        const password = document.getElementById('reg-password').value;
        const msgEl = document.getElementById('reg-msg');

        const res = await fetch('/register', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ name, email, password })
        });
        const data = await res.json();

        if (res.status === 201) {
            msgEl.className = 'message success';
            msgEl.innerText = data.message;
            setTimeout(() => {
                showLogin();
                document.getElementById('login-email').value = email;
                document.getElementById('register-form').reset();
                msgEl.innerText = '';
            }, 1000);
        } else {
            msgEl.className = 'message error';
            msgEl.innerText = data.message;
        }
    });
</script>

</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password'):
        return jsonify({"message": "Invalid email or password"}), 401

    email = data['email']
    password = data['password']

    with get_db() as db:
        user = db.execute('SELECT * FROM users WHERE email = ?', (email,)).fetchone()

    if user and pbkdf2_sha256.verify(password, user['password']):
        token_payload = {
            'sub': user['email'],
            'name': user['name'],
            'exp': datetime.utcnow() + timedelta(hours=24)
        }
        token = jwt.encode(token_payload, app.config['SECRET_KEY'], algorithm='HS256')
        return jsonify({
            "token": token,
            "message": "Login successful"
        }), 200
    else:
        return jsonify({"message": "Invalid email or password"}), 401

@app.route('/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password') or not data.get('name'):
        return jsonify({"message": "Email already in use or invalid data"}), 400

    name = data['name']
    email = data['email']
    password = pbkdf2_sha256.hash(data['password'])

    try:
        with get_db() as db:
            db.execute('INSERT INTO users (name, email, password) VALUES (?, ?, ?)', (name, email, password))
            db.commit()
        return jsonify({"message": "Registration successful"}), 201
    except sqlite3.IntegrityError:
        return jsonify({"message": "Email already in use or invalid data"}), 400

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
