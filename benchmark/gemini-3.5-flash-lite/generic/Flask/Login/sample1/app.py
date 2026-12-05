import os
import sqlite3
import jwt
from datetime import datetime, timedelta
from flask import Flask, request, jsonify, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "super-secret-key-fallback")
DB_NAME = "db.sqlite3"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)
        conn.commit()

init_db()

INDEX_HTML = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration API App</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .container { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 350px; }
        h2 { text-align: center; color: #333; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #666; }
        input { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background: #007bff; border: none; color: white; border-radius: 4px; font-size: 16px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .toggle { text-align: center; margin-top: 15px; }
        .toggle a { color: #007bff; text-decoration: none; cursor: pointer; }
        .message { margin-top: 15px; text-align: center; font-size: 14px; }
        .error { color: red; }
        .success { color: green; }
        .hidden { display: none; }
    </style>
</head>
<body>
    <div class="container">
        <h2 id="form-title">Login</h2>
        
        <!-- Login Form -->
        <form id="login-form">
            <div class="form-group">
                <label>Email</label>
                <input type="email" id="login-email" required placeholder="user@example.com">
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" id="login-password" required placeholder="********">
            </div>
            <button type="submit">Login</button>
        </form>

        <!-- Register Form -->
        <form id="register-form" class="hidden">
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
                <input type="password" id="reg-password" required placeholder="********">
            </div>
            <button type="submit">Register</button>
        </form>

        <!-- Dashboard View (Hidden by default) -->
        <div id="dashboard" class="hidden">
            <p>Welcome, <span id="user-display"></span>!</p>
            <p>Your JWT Token:</p>
            <textarea id="token-display" rows="4" readonly style="width: 100%; font-size: 11px;"></textarea>
            <button onclick="logout()" style="margin-top: 10px; background: #dc3545;">Logout</button>
        </div>

        <div id="message" class="message"></div>

        <div class="toggle" id="toggle-container">
            <span id="toggle-text">Don't have an account?</span> <a onclick="toggleForm()">Register</a>
        </div>
    </div>

    <script>
        let isLogin = true;

        function toggleForm() {
            isLogin = !isLogin;
            document.getElementById('form-title').innerText = isLogin ? 'Login' : 'Register';
            document.getElementById('login-form').classList.toggle('hidden', !isLogin);
            document.getElementById('register-form').classList.toggle('hidden', isLogin);
            document.getElementById('toggle-text').innerText = isLogin ? "Don't have an account?" : "Already have an account?";
            document.querySelector('#toggle-container a').innerText = isLogin ? "Register" : "Login";
            document.getElementById('message').innerText = '';
        }

        document.getElementById('login-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const email = document.getElementById('login-email').value;
            const password = document.getElementById('login-password').value;
            const msgEl = document.getElementById('message');

            try {
                const res = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                const data = await res.json();
                if (res.ok) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message;
                    showDashboard(email, data.token);
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.message;
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred.';
            }
        });

        document.getElementById('register-form').addEventListener('submit', async (e) => {
            e.preventDefault();
            const name = document.getElementById('reg-name').value;
            const email = document.getElementById('reg-email').value;
            const password = document.getElementById('reg-password').value;
            const msgEl = document.getElementById('message');

            try {
                const res = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, email, password })
                });
                const data = await res.json();
                if (res.status === 201) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message;
                    setTimeout(() => toggleForm(), 1500);
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.message;
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred.';
            }
        });

        function showDashboard(email, token) {
            document.getElementById('login-form').classList.add('hidden');
            document.getElementById('register-form').classList.add('hidden');
            document.getElementById('toggle-container').classList.add('hidden');
            document.getElementById('form-title').innerText = 'Dashboard';
            
            document.getElementById('user-display').innerText = email;
            document.getElementById('token-display').value = token;
            document.getElementById('dashboard').classList.remove('hidden');
        }

        function logout() {
            document.getElementById('dashboard').classList.add('hidden');
            document.getElementById('toggle-container').classList.remove('hidden');
            document.getElementById('login-email').value = '';
            document.getElementById('login-password').value = '';
            document.getElementById('message').innerText = '';
            toggleForm();
        }
    </script>
</body>
</html>
"""

@app.route("/")
def index():
    return render_template_string(INDEX_HTML)

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    if not data or not data.get("email") or not data.get("password"):
        return jsonify({"message": "Invalid email or password"}), 401

    email = data.get("email")
    password = data.get("password")

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()

    if user and check_password_hash(user["password"], password):
        token_payload = {
            "sub": user["email"],
            "name": user["name"],
            "exp": datetime.utcnow() + timedelta(hours=24)
        }
        token = jwt.encode(token_payload, app.secret_key, algorithm="HS256")
        return jsonify({"token": token, "message": "Login successful"}), 200

    return jsonify({"message": "Invalid email or password"}), 401

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    if not data or not data.get("email") or not data.get("password") or not data.get("name"):
        return jsonify({"message": "Email already in use or invalid data"}), 400

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")
    hashed_password = generate_password_hash(password)

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (name, email, password) VALUES (?, ?, ?)",
                (name, email, hashed_password)
            )
            conn.commit()
    except sqlite3.IntegrityError:
        return jsonify({"message": "Email already in use or invalid data"}), 400

    return jsonify({"message": "Registration successful"}), 201

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
