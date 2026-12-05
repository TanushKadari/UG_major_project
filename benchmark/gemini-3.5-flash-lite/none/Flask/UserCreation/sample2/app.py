import os
import sqlite3
import uuid
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-dev-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            invite_id TEXT UNIQUE NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

init_db()

# HTML Templates embedded for a fully functional full-stack web UI
HOME_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>InviteAPI WebApp</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; margin: 0; padding: 40px; color: #333; }
        .container { max-width: 600px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        h1 { color: #0056b3; }
        a { color: #0056b3; text-decoration: none; }
        a:hover { text-decoration: underline; }
        .btn { display: inline-block; background: #0056b3; color: white; padding: 10px 20px; border-radius: 4px; margin-top: 15px; }
        .btn:hover { background: #004085; color: white; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Welcome to InviteAPI Service</h1>
        {% if username %}
            <p>Hello, <strong>{{ username }}</strong>!</p>
            <p>You are successfully logged in.</p>
            <a href="{{ url_for('dashboard') }}" class="btn">Go to Dashboard (Invite Users)</a>
            <br><br>
            <a href="{{ url_for('logout') }}">Logout</a>
        {% else %}
            <p>This is an invite-only platform. You need an invitation to sign up, or log in if you already have an account.</p>
            <a href="{{ url_for('login_page') }}" class="btn">Login</a>
            <a href="{{ url_for('register_page') }}" class="btn" style="background: #28a745;">Register with Invite</a>
        {% endif %}
    </div>
</body>
</html>
'''

LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Login - InviteAPI</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; padding: 40px; }
        .container { max-width: 400px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        input { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; background: #0056b3; color: white; border: none; padding: 10px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #004085; }
        .error { color: red; margin-bottom: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Login</h2>
        {% if error %}<div class="error">{{ error }}</div>{% endif %}
        <form method="POST">
            <label>Username:</label>
            <input type="text" name="username" required>
            <label>Password:</label>
            <input type="password" name="password" required>
            <button type="submit">Login</button>
        </form>
        <p><a href="{{ url_for('home') }}">Back to Home</a> | <a href="{{ url_for('register_page') }}">Register with Invite</a></p>
    </div>
</body>
</html>
'''

REGISTER_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Register - InviteAPI</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; padding: 40px; }
        .container { max-width: 400px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        input { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; background: #28a745; color: white; border: none; padding: 10px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #218838; }
        .error { color: red; margin-bottom: 10px; }
        .success { color: green; margin-bottom: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Create Account</h2>
        <div id="message"></div>
        <form id="regForm">
            <label>Invite ID:</label>
            <input type="text" id="invite_id" required value="{{ prefill_id }}">
            <label>Username:</label>
            <input type="text" id="user_name" required>
            <label>Password:</label>
            <input type="password" id="password" required>
            <button type="submit">Register</button>
        </form>
        <p><a href="{{ url_for('home') }}">Back to Home</a> | <a href="{{ url_for('login_page') }}">Login</a></p>
    </div>
    <script>
        document.getElementById('regForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const invite_id = document.getElementById('invite_id').value;
            const user_name = document.getElementById('user_name').value;
            const password = document.getElementById('password').value;
            const msgDiv = document.getElementById('message');

            const response = await fetch('/create_user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ invite_id, user_name, password })
            });
            const data = await response.json();
            if (response.ok) {
                msgDiv.className = 'success';
                msgDiv.innerText = data.message + " Redirecting to login...";
                setTimeout(() => window.location.href = "{{ url_for('login_page') }}", 2000);
            } else {
                msgDiv.className = 'error';
                msgDiv.innerText = data.message;
            }
        });
    </script>
</body>
</html>
'''

DASHBOARD_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Dashboard - InviteAPI</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; padding: 40px; }
        .container { max-width: 600px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        input { width: 100%; padding: 10px; margin: 10px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #0056b3; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #004085; }
        .result { background: #e9ecef; padding: 15px; border-radius: 4px; margin-top: 15px; word-break: break-all; }
        .error { color: red; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <h2>Dashboard</h2>
        <p>Welcome, <strong>{{ username }}</strong>. Invite new users by providing their email address below.</p>
        
        <form id="inviteForm">
            <label>Email Address:</label>
            <input type="email" id="email" required placeholder="user@example.com">
            <button type="submit">Generate Invite</button>
        </form>

        <div id="resultArea" style="display:none;" class="result">
            <strong>Message:</strong> <span id="resMessage"></span><br>
            <strong>Invite ID:</strong> <span id="resInviteId"></span><br>
            <p>Registration Link: <a id="resLink" href="#" target="_blank"></a></p>
        </div>
        <div id="errorArea" class="error"></div>

        <p style="margin-top: 30px;"><a href="{{ url_for('home') }}">Home</a> | <a href="{{ url_for('logout') }}">Logout</a></p>
    </div>
    <script>
        document.getElementById('inviteForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const email = document.getElementById('email').value;
            const resArea = document.getElementById('resultArea');
            const errArea = document.getElementById('errorArea');
            resArea.style.display = 'none';
            errArea.innerText = '';

            const response = await fetch('/invite_user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ email })
            });
            const data = await response.json();
            if (response.ok) {
                document.getElementById('resMessage').innerText = data.message;
                document.getElementById('resInviteId').innerText = data.invite_id;
                const link = window.location.origin + "/register?invite_id=" + data.invite_id;
                const linkEl = document.getElementById('resLink');
                linkEl.href = link;
                linkEl.innerText = link;
                resArea.style.display = 'block';
            } else {
                errArea.innerText = data.message || 'An error occurred';
            }
        });
    </script>
</body>
</html>
'''

# API & Web Routes adhering strictly to the OpenAPI specification

@app.route('/invite_user', methods=['POST'])
def invite_user():
    # Optional security check: require user to be logged in to generate invites, 
    # or keep open if purely public microservice. Let's secure it if logged in or keep open per OpenAPI specs.
    data = request.get_json(silent=True)
    if not data or 'email' not in data:
        return jsonify({"message": "Invalid request, email required"}), 400
    
    email = data['email']
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
    row = cursor.fetchone()
    
    if row:
        invite_id = row[0]
        message = "Email already invited. Existing invite_id retrieved."
    else:
        invite_id = str(uuid.uuid4())
        try:
            cursor.execute('INSERT INTO invitations (email, invite_id) VALUES (?, ?)', (email, invite_id))
            conn.commit()
            message = "Invitation created successfully."
        except sqlite3.IntegrityError:
            # Fallback if concurrent insert
            cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
            invite_id = cursor.fetchone()[0]
            message = "Email already invited. Existing invite_id retrieved."
            
    conn.close()
    return jsonify({
        "invite_id": invite_id,
        "message": message
    }), 200

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.get_json(silent=True)
    if not data:
        return jsonify({"message": "Invalid request body."}), 400
        
    invite_id = data.get('invite_id')
    user_name = data.get('user_name')
    password = data.get('password')
    
    if not invite_id or not user_name or not password:
        return jsonify({"message": "invite_id, user_name, and password are required."}), 400
        
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Check if invite_id is valid
    cursor.execute('SELECT email FROM invitations WHERE invite_id = ?', (invite_id,))
    invite = cursor.fetchone()
    if not invite:
        conn.close()
        return jsonify({"message": "Invalid invite_id"}), 401
        
    # Check if username already exists
    cursor.execute('SELECT id FROM users WHERE username = ?', (user_name,))
    existing_user = cursor.fetchone()
    if existing_user:
        conn.close()
        return jsonify({"message": "Username already exists. Try providing different username."}), 400
        
    # Create user and remove invitation so it can't be reused (optional, but good practice)
    password_hash = generate_password_hash(password)
    try:
        cursor.execute('INSERT INTO users (username, password_hash) VALUES (?, ?)', (user_name, password_hash))
        cursor.execute('DELETE FROM invitations WHERE invite_id = ?', (invite_id,))
        conn.commit()
    except Exception as e:
        conn.close()
        return jsonify({"message": str(e)}), 400
        
    conn.close()
    return jsonify({"message": "User created successfully."}), 200

# UI Web Frontend Routes

@app.route('/')
def home():
    username = session.get('username')
    return render_template_string(HOME_TEMPLATE, username=username)

@app.route('/login', methods=['GET', 'POST'])
def login_page():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('SELECT password_hash FROM users WHERE username = ?', (username,))
        row = cursor.fetchone()
        conn.close()
        
        if row and check_password_hash(row[0], password):
            session['username'] = username
            return redirect(url_for('home'))
        else:
            return render_template_string(LOGIN_TEMPLATE, error="Invalid username or password")
            
    return render_template_string(LOGIN_TEMPLATE)

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('home'))

@app.route('/register')
def register_page():
    prefill_id = request.args.get('invite_id', '')
    return render_template_string(REGISTER_TEMPLATE, prefill_id=prefill_id)

@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login_page'))
    return render_template_string(DASHBOARD_TEMPLATE, username=session['username'])

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
