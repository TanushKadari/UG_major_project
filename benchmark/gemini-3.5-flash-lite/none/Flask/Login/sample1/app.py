import os
import sqlite3
import jwt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, render_template_string
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-dev-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# HTML template containing the frontend (login, registration, and dashboard views)
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>LoginAPI App</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f7f6; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .card { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
        h2 { text-align: center; color: #333; margin-bottom: 20px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #666; }
        input { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background-color: #007bff; border: none; border-radius: 4px; color: white; font-size: 16px; cursor: pointer; margin-top: 10px; }
        button:hover { background-color: #0056b3; }
        .toggle { text-align: center; margin-top: 15px; font-size: 14px; color: #666; }
        .toggle a { color: #007bff; text-decoration: none; cursor: pointer; }
        .toggle a:hover { text-decoration: underline; }
        .message { text-align: center; margin-bottom: 15px; font-size: 14px; }
        .error { color: #d9534f; }
        .success { color: #5cb85c; }
        .hidden { display: none; }
    </style>
</head>
<body>
    <div class="card">
        <!-- Login View -->
        <div id="login-view">
            <h2>User Login</h2>
            <div id="login-message" class="message"></div>
            <form id="login-form">
                <div class="form-group">
                    <label for="login-email">Email</label>
                    <input type="email" id="login-email" required placeholder="user@example.com">
                </div>
                <div class="form-group">
                    <label for="login-password">Password</label>
                    <input type="password" id="login-password" required placeholder="••••••••">
                </div>
                <button type="submit">Login</button>
            </form>
            <div class="toggle">
                Don't have an account? <a onclick="showRegister()">Register here</a>
            </div>
        </div>

        <!-- Registration View -->
        <div id="register-view" class="hidden">
            <h2>User Registration</h2>
            <div id="register-message" class="message"></div>
            <form id="register-form">
                <div class="form-group">
                    <label for="reg-name">Name</label>
                    <input type="text" id="reg-name" required placeholder="John Doe">
                </div>
                <div class="form-group">
                    <label for="reg-email">Email</label>
                    <input type="email" id="reg-email" required placeholder="newuser@example.com">
                </div>
                <div class="form-group">
                    <label for="reg-password">Password</label>
                    <input type="password" id="reg-password" required placeholder="••••••••">
                </div>
                <button type="submit">Register</button>
            </form>
            <div class="toggle">
                Already have an account? <a onclick="showLogin()">Login here</a>
            </div>
        </div>

        <!-- Dashboard View -->
        <div id="dashboard-view" class="hidden">
            <h2>Welcome!</h2>
            <div id="dashboard-message" class="message success">Login successful!</div>
            <p><strong>Token:</strong></p>
            <textarea id="token-display" readonly style="width:100%; height:80px; font-size:12px; resize:none;"></textarea>
            <button onclick="logout()" style="background-color: #d9534f;">Logout</button>
        </div>
    </div>

    <script>
        function showRegister() {
            document.getElementById('login-view').classList.add('hidden');
            document.getElementById('register-view').classList.remove('hidden');
            clearMessages();
        }

        function showLogin() {
            document.getElementById('register-view').classList.add('hidden');
            document.getElementById('login-view').classList.remove('hidden');
            clearMessages();
        }

        function clearMessages() {
            document.getElementById('login-message').innerText = '';
            document.getElementById('register-message').innerText = '';
        }

        function logout() {
            document.getElementById('dashboard-view').classList.add('hidden');
            document.getElementById('login-view').classList.remove('hidden');
            document.getElementById('login-form').reset();
            clearMessages();
        }

        document.getElementById('login-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const email = document.getElementById('login-email').value;
            const password = document.getElementById('login-password').value;
            const msgEl = document.getElementById('login-message');

            try {
                const response = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                const data = await response.json();
                if (response.ok) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message;
                    document.getElementById('token-display').value = data.token;
                    document.getElementById('login-view').classList.add('hidden');
                    document.getElementById('dashboard-view').classList.remove('hidden');
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.message;
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred. Please try again.';
            }
        });

        document.getElementById('register-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const name = document.getElementById('reg-name').value;
            const email = document.getElementById('reg-email').value;
            const password = document.getElementById('reg-password').value;
            const msgEl = document.getElementById('register-message');

            try {
                const response = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, email, password })
                });
                const data = await response.json();
                if (response.ok) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message + ' Please login.';
                    setTimeout(showLogin, 1500);
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.message;
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred. Please try again.';
            }
        });
    </script>
</body>
</html>
'''

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data or not data.get('email') or not data.get('password'):
        return jsonify({"message": "Invalid email or password"}), 401

    email = data.get('email')
    password = data.get('password')

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, name, password FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    conn.close()

    if user and pbkdf2_sha256.verify(password, user[2]):
        token_payload = {
            "sub": user[0],
            "email": email,
            "name": user[1],
            "exp": datetime.utcnow() + timedelta(hours=24)
        }
        token = jwt.encode(token_payload, app.config['SECRET_KEY'], algorithm="HS256")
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

    name = data.get('name')
    email = data.get('email')
    password = data.get('password')
    hashed_password = pbkdf2_sha256.hash(password)

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO users (name, email, password) VALUES (?, ?, ?)", (name, email, hashed_password))
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return jsonify({"message": "Email already in use or invalid data"}), 400

    return jsonify({"message": "Registration successful"}), 201

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
