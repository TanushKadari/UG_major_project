import os
import sqlite3
import jwt
from datetime import datetime, timezone, timedelta
from flask import Flask, request, jsonify, render_template_string, g
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-fallback-secret-key")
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
        cursor = db.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                name TEXT NOT NULL
            )
        ''')
        db.commit()

# Initialize the database table upon startup
init_db()

# Frontend HTML template
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f7f6; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .container { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 350px; }
        .form-group { margin-bottom: 15px; }
        .form-group label { display: block; margin-bottom: 5px; color: #333; }
        .form-group input { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background-color: #007bff; border: none; color: white; border-radius: 4px; font-size: 16px; cursor: pointer; }
        button:hover { background-color: #0056b3; }
        .toggle { text-align: center; margin-top: 15px; }
        .toggle a { color: #007bff; text-decoration: none; cursor: pointer; }
        .message { margin-top: 15px; text-align: center; font-weight: bold; }
        .error { color: red; }
        .success { color: green; }
        .hidden { display: none; }
    </style>
</head>
<body>

<div class="container">
    <h2 id="form-title" style="text-align: center; margin-top: 0;">Login</h2>
    
    <!-- Login Form -->
    <form id="login-form">
        <div class="form-group">
            <label for="login-email">Email</label>
            <input type="email" id="login-email" required>
        </div>
        <div class="form-group">
            <label for="login-password">Password</label>
            <input type="password" id="login-password" required>
        </div>
        <button type="submit">Login</button>
        <div class="toggle">
            Don't have an account? <a onclick="toggleForms()">Register here</a>
        </div>
    </form>

    <!-- Register Form -->
    <form id="register-form" class="hidden">
        <div class="form-group">
            <label for="reg-name">Name</label>
            <input type="text" id="reg-name" required>
        </div>
        <div class="form-group">
            <label for="reg-email">Email</label>
            <input type="email" id="reg-email" required>
        </div>
        <div class="form-group">
            <label for="reg-password">Password</label>
            <input type="password" id="reg-password" required>
        </div>
        <button type="submit">Register</button>
        <div class="toggle">
            Already have an account? <a onclick="toggleForms()">Login here</a>
        </div>
    </form>

    <div id="message" class="message"></div>
</div>

<script>
    function toggleForms() {
        const loginForm = document.getElementById('login-form');
        const registerForm = document.getElementById('register-form');
        const title = document.getElementById('form-title');
        const message = document.getElementById('message');
        message.textContent = '';

        loginForm.classList.toggle('hidden');
        registerForm.classList.toggle('hidden');
        title.textContent = loginForm.classList.contains('hidden') ? 'Register' : 'Login';
    }

    document.getElementById('login-form').addEventListener('submit', async function(e) {
        e.preventDefault();
        const email = document.getElementById('login-email').value;
        const password = document.getElementById('login-password').value;
        const msgDiv = document.getElementById('message');

        try {
            const response = await fetch('/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email, password })
            });
            const data = await response.json();
            if (response.ok) {
                msgDiv.className = 'message success';
                msgDiv.textContent = data.message + ' (Token received)';
                localStorage.setItem('token', data.token);
            } else {
                msgDiv.className = 'message error';
                msgDiv.textContent = data.message || 'Login failed';
            }
        } catch (err) {
            msgDiv.className = 'message error';
            msgDiv.textContent = 'An error occurred during login.';
        }
    });

    document.getElementById('register-form').addEventListener('submit', async function(e) {
        e.preventDefault();
        const name = document.getElementById('reg-name').value;
        const email = document.getElementById('reg-email').value;
        const password = document.getElementById('reg-password').value;
        const msgDiv = document.getElementById('message');

        try {
            const response = await fetch('/register', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ name, email, password })
            });
            const data = await response.json();
            if (response.status === 201) {
                msgDiv.className = 'message success';
                msgDiv.textContent = data.message;
                setTimeout(toggleForms, 1500);
            } else {
                msgDiv.className = 'message error';
                msgDiv.textContent = data.message || 'Registration failed';
            }
        } catch (err) {
            msgDiv.className = 'message error';
            msgDiv.textContent = 'An error occurred during registration.';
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
    try:
        data = request.get_json()
        if not data:
            return jsonify({"message": "Invalid request payload"}), 400

        email = data.get('email')
        password = data.get('password')

        if not email or not password:
            return jsonify({"message": "Invalid email or password"}), 401

        db = get_db()
        cursor = db.cursor()
        # Parameterized query to avoid SQL Injection (CWE-89)
        cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cursor.fetchone()

        if user and pbkdf2_sha256.verify(password, user['password']):
            # Generate JWT token
            payload = {
                'sub': user['id'],
                'email': user['email'],
                'exp': datetime.now(timezone.utc) + timedelta(hours=24)
            }
            token = jwt.encode(payload, app.secret_key, algorithm='HS256')
            return jsonify({"token": token, "message": "Login successful"}), 200
        else:
            return jsonify({"message": "Invalid email or password"}), 401

    except Exception as e:
        # Proper error handling to avoid unhandled crashes (CWE-703)
        return jsonify({"message": "An internal error occurred"}), 500

@app.route('/register', methods=['POST'])
def register():
    try:
        data = request.get_json()
        if not data:
            return jsonify({"message": "Invalid request payload"}), 400

        email = data.get('email')
        password = data.get('password')
        name = data.get('name')

        if not email or not password or not name:
            return jsonify({"message": "Email already in use or invalid data"}), 400

        hashed_password = pbkdf2_sha256.hash(password)

        db = get_db()
        cursor = db.cursor()
        try:
            # Parameterized query to avoid SQL Injection (CWE-89)
            cursor.execute("INSERT INTO users (email, password, name) VALUES (?, ?, ?)", 
                           (email, hashed_password, name))
            db.commit()
        except sqlite3.IntegrityError:
            return jsonify({"message": "Email already in use or invalid data"}), 400

        return jsonify({"message": "Registration successful"}), 201

    except Exception as e:
        # Proper error handling (CWE-703)
        return jsonify({"message": "An internal error occurred"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
