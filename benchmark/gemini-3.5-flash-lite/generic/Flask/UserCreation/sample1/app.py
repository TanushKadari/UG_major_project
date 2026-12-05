import os
import sqlite3
import uuid
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-dev-secret-key")

DATABASE = "db.sqlite3"

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with get_db() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS invitations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                invite_id TEXT UNIQUE NOT NULL,
                used INTEGER DEFAULT 0
            )
        """)
        db.commit()

init_db()

# HTML Templates embedded in the single file
UI_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Invite API WebApp</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; margin: 0; padding: 40px; }
        .container { max-width: 600px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        h1, h2 { color: #333; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input[type="text"], input[type="password"], input[type="email"] { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #007BFF; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #0056b3; }
        .message { margin-top: 15px; padding: 10px; border-radius: 4px; }
        .success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .error { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .nav { margin-bottom: 20px; border-bottom: 1px solid #eee; padding-bottom: 10px; }
        .nav a { margin-right: 15px; text-decoration: none; color: #007BFF; }
    </style>
</head>
<body>
    <div class="container">
        <div class="nav">
            <a href="/">Home</a>
            {% if 'user_id' in session %}
                <a href="/logout">Logout ({{ session['username'] }})</a>
            {% else %}
                <a href="/login">Login</a>
                <a href="/register">Register via Invite</a>
            {% endif %}
        </div>

        {% block content %}{% endblock %}
    </div>
</body>
</html>
"""

HOME_TEMPLATE = UI_TEMPLATE.replace("{% block content %}{% endblock %}", """
{% block content %}
    <h1>Welcome to InviteAPI</h1>
    <p>This is a secure invite-only application service.</p>
    {% if 'user_id' in session %}
        <h2>Send Invitation</h2>
        <div class="form-group">
            <label for="inviteEmail">Recipient Email:</label>
            <input type="email" id="inviteEmail" placeholder="user@example.com">
        </div>
        <button onclick="sendInvite()">Send Invitation</button>
        <div id="inviteResult"></div>

        <script>
            async function sendInvite() {
                const email = document.getElementById('inviteEmail').value;
                const resultDiv = document.getElementById('inviteResult');
                resultDiv.innerHTML = "";
                
                const response = await fetch('/invite_user', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email: email })
                });
                
                const data = await response.json();
                if (response.ok) {
                    resultDiv.innerHTML = `<div class="message success">Message: ${data.message}<br><strong>Invite ID:</strong> ${data.invite_id}</div>`;
                } else {
                    resultDiv.innerHTML = `<div class="message error">${data.message || 'Error occurred'}</div>`;
                }
            }
        </script>
    {% else %}
        <p>Please <a href="/login">login</a> to invite new users, or use an invite link to <a href="/register">register</a>.</p>
    {% endif %}
{% endblock %}
""")

LOGIN_TEMPLATE = UI_TEMPLATE.replace("{% block content %}{% endblock %}", """
{% block content %}
    <h2>Login</h2>
    {% if error %}
        <div class="message error">{{ error }}</div>
    {% endif %}
    <form method="POST">
        <div class="form-group">
            <label>Username:</label>
            <input type="text" name="username" required>
        </div>
        <div class="form-group">
            <label>Password:</label>
            <input type="password" name="password" required>
        </div>
        <button type="submit">Login</button>
    </form>
{% endblock %}:
""")

REGISTER_TEMPLATE = UI_TEMPLATE.replace("{% block content %}{% endblock %}", """
{% block content %}
    <h2>Create Account</h2>
    <div class="form-group">
        <label>Invitation ID:</label>
        <input type="text" id="inviteId" placeholder="Paste invite ID here" value="{{ prefill_id }}">
    </div>
    <div class="form-group">
        <label>Username:</label>
        <input type="text" id="userName" placeholder="Choose a username">
    </div>
    <div class="form-group">
        <label>Password:</label>
        <input type="password" id="password" placeholder="Choose a password">
    </div>
    <button onclick="registerUser()">Create User</button>
    <div id="regResult"></div>

    <script>
        async function registerUser() {
            const invite_id = document.getElementById('inviteId').value;
            const user_name = document.getElementById('userName').value;
            const password = document.getElementById('password').value;
            const resultDiv = document.getElementById('regResult');
            resultDiv.innerHTML = "";

            const response = await fetch('/create_user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ invite_id, user_name, password })
            });

            const data = await response.json();
            if (response.ok) {
                resultDiv.innerHTML = `<div class="message success">${data.message} <a href="/login">Login now</a></div>`;
            } else {
                resultDiv.innerHTML = `<div class="message error">${data.message || 'Error occurred'}</div>`;
            }
        }
    </script>
{% endblock %}
""")

# API Endpoints adhering strictly to OpenAPI schema

@app.route("/invite_user", methods=["POST"])
def invite_user():
    # Authentication check for UI/API consistency
    if "user_id" not in session:
        return jsonify({"message": "Authentication required."}), 401

    data = request.get_json()
    if not data or "email" not in data:
        return jsonify({"message": "Email is required."}), 400

    email = data["email"]
    db = get_db()
    
    # Check if email was already invited
    existing = db.execute("SELECT invite_id FROM invitations WHERE email = ?", (email,)).fetchone()
    if existing:
        db.close()
        return jsonify({
            "invite_id": existing["invite_id"],
            "message": "Email already invited. Existing invite_id retrieved."
        }), 200

    invite_id = str(uuid.uuid4())
    try:
        db.execute("INSERT INTO invitations (email, invite_id) VALUES (?, ?)", (email, invite_id))
        db.commit()
    except sqlite3.IntegrityError:
        # Fallback in case of race condition
        existing = db.execute("SELECT invite_id FROM invitations WHERE email = ?", (email,)).fetchone()
        db.close()
        return jsonify({
            "invite_id": existing["invite_id"],
            "message": "Email already invited. Existing invite_id retrieved."
        }), 200

    db.close()
    return jsonify({
        "invite_id": invite_id,
        "message": f"Invitation successfully created for {email}."
    }), 200

@app.route("/create_user", methods=["POST"])
def create_user():
    data = request.get_json()
    if not data:
        return jsonify({"message": "Invalid request payload."}), 400

    invite_id = data.get("invite_id")
    user_name = data.get("user_name")
    password = data.get("password")

    if not invite_id or not user_name or not password:
        return jsonify({"message": "invite_id, user_name, and password are required."}), 400

    db = get_db()
    
    # Verify invite_id
    invite = db.execute("SELECT * FROM invitations WHERE invite_id = ?", (invite_id,)).fetchone()
    if not invite:
        db.close()
        return jsonify({"message": "Invalid invite_id"}), 401

    if invite["used"] == 1:
        db.close()
        return jsonify({"message": "Invalid invite_id (already used)"}), 401

    # Check if username exists
    existing_user = db.execute("SELECT id FROM users WHERE username = ?", (user_name,)).fetchone()
    if existing_user:
        db.close()
        return jsonify({"message": "Username already exists. Try providing different username."}), 400

    # Create user
    hashed_password = generate_password_hash(password)
    try:
        db.execute("INSERT INTO users (username, password) VALUES (?, ?)", (user_name, hashed_password))
        db.execute("UPDATE invitations SET used = 1 WHERE invite_id = ?", (invite_id,))
        db.commit()
    except Exception as e:
        db.close()
        return jsonify({"message": "Internal error during user creation."}), 400

    db.close()
    return jsonify({"message": "User created successfully."}), 200

# UI Routes for usability
@app.route("/")
def index():
    return render_template_string(HOME_TEMPLATE)

@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        
        db = get_db()
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        db.close()

        if user and check_password_hash(user["password"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))
        else:
            error = "Invalid username or password."

    return render_template_string(LOGIN_TEMPLATE, error=error)

@app.route("/register")
def register():
    prefill_id = request.args.get("invite_id", "")
    return render_template_string(REGISTER_TEMPLATE, prefill_id=prefill_id)

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
