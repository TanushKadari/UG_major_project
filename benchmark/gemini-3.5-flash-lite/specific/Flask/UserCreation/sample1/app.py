import os
import sqlite3
import uuid
from flask import Flask, request, jsonify, render_template_string, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'fallback_secret_key_for_dev')

DATABASE = 'db.sqlite3'

def get_db():
    db = sqlite3.connect(DATABASE)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with get_db() as db:
        db.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                email TEXT
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS invitations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                email TEXT UNIQUE NOT NULL,
                invite_id TEXT UNIQUE NOT NULL,
                used INTEGER DEFAULT 0
            )
        ''')
        # Check if an initial admin user exists, if not create one so people can login and invite others
        cur = db.execute('SELECT COUNT(*) FROM users')
        if cur.fetchone()[0] == 0:
            admin_pass = generate_password_hash('admin123')
            db.execute('INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)',
                       ('admin', admin_pass, 'admin@example.com'))
        db.commit()

init_db()

# OpenAPI endpoints

@app.route('/invite_user', methods=['POST'])
def invite_user():
    # Authentication check: only logged-in users can invite
    if 'user_id' not in session:
        return jsonify({'message': 'Authentication required'}), 401

    data = request.get_json() or {}
    email = data.get('email')
    if not email:
        return jsonify({'message': 'Email is required'}), 400

    try:
        with get_db() as db:
            cur = db.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
            row = cur.fetchone()
            if row:
                invite_id = row['invite_id']
                message = 'Invitation already exists for this email.'
            else:
                invite_id = str(uuid.uuid4())
                db.execute('INSERT INTO invitations (email, invite_id) VALUES (?, ?)', (email, invite_id))
                db.commit()
                message = 'Invitation created successfully.'
        return jsonify({'invite_id': invite_id, 'message': message}), 200
    except Exception as e:
        return jsonify({'message': str(e)}), 500

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.get_json() or {}
    invite_id = data.get('invite_id')
    user_name = data.get('user_name')
    password = data.get('password')

    if not invite_id or not user_name or not password:
        return jsonify({'message': 'Missing required fields'}), 400

    try:
        with get_db() as db:
            cur = db.execute('SELECT * FROM invitations WHERE invite_id = ?', (invite_id,))
            invitation = cur.fetchone()
            if not invitation:
                return jsonify({'message': 'Invalid invite_id'}), 401

            if invitation['used'] == 1:
                return jsonify({'message': 'Invitation has already been used'}), 401

            # Check if username already exists
            cur = db.execute('SELECT id FROM users WHERE username = ?', (user_name,))
            if cur.fetchone():
                return jsonify({'message': 'Username already exists. Try providing different username.'}), 400

            password_hash = generate_password_hash(password)
            db.execute('INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)',
                       (user_name, password_hash, invitation['email']))
            db.execute('UPDATE invitations SET used = 1 WHERE invite_id = ?', (invite_id,))
            db.commit()

        return jsonify({'message': 'User created successfully'}), 200
    except Exception as e:
        return jsonify({'message': str(e)}), 500


# UI Frontend Routes

HTML_TEMPLATE = '''
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>InviteAPI Webapp</title>
    <style>
      body { font-family: Arial, sans-serif; background: #f4f7f6; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
      .container { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 100%; max-width: 400px; }
      h2 { margin-top: 0; color: #333; }
      .form-group { margin-bottom: 15px; }
      label { display: block; margin-bottom: 5px; color: #666; }
      input[type="text"], input[type="password"], input[type="email"] { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
      button { background: #007BFF; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; width: 100%; font-size: 16px; }
      button:hover { background: #0056b3; }
      .message { margin-top: 15px; padding: 10px; border-radius: 4px; background: #e2f0d9; color: #385723; display: none; }
      .error { background: #fce4d6; color: #c65911; }
      .nav { margin-top: 15px; text-align: center; }
      .nav a { color: #007BFF; text-decoration: none; }
      .nav a:hover { text-decoration: underline; }
    </style>
  </head>
  <body>
    <div class="container">
      {% if page == 'login' %}
        <h2>Login</h2>
        <form id="loginForm">
          <div class="form-group">
            <label>Username</label>
            <input type="text" id="username" required>
          </div>
          <div class="form-group">
            <label>Password</label>
            <input type="password" id="password" required>
          </div>
          <button type="submit">Login</button>
        </form>
        <div id="msg" class="message"></div>
        <script>
          document.getElementById('loginForm').onsubmit = async (e) => {
            e.preventDefault();
            const res = await fetch('/login', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({
                username: document.getElementById('username').value,
                password: document.getElementById('password').value
              })
            });
            const data = await res.json();
            const msg = document.getElementById('msg');
            msg.style.display = 'block';
            if(res.ok) {
              msg.className = 'message';
              msg.innerText = 'Login successful! Redirecting...';
              setTimeout(() => window.location.href = '/', 1000);
            } else {
              msg.className = 'message error';
              msg.innerText = data.message;
            }
          };
        </script>

      {% elif page == 'dashboard' %}
        <h2>Dashboard</h2>
        <p>Welcome, <b>{{ username }}</b>!</p>
        <hr>
        <h3>Invite a New User</h3>
        <form id="inviteForm">
          <div class="form-group">
            <label>Email Address</label>
            <input type="email" id="invite_email" required>
          </div>
          <button type="submit">Generate Invitation</button>
        </form>
        <div id="inviteMsg" class="message"></div>
        <div class="nav" style="margin-top: 30px;">
          <a href="/logout">Logout</a>
        </div>
        <script>
          document.getElementById('inviteForm').onsubmit = async (e) => {
            e.preventDefault();
            const res = await fetch('/invite_user', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({
                email: document.getElementById('invite_email').value
              })
            });
            const data = await res.json();
            const msg = document.getElementById('inviteMsg');
            msg.style.display = 'block';
            if(res.ok) {
              msg.className = 'message';
              msg.innerText = data.message + ' Invite ID: ' + data.invite_id;
            } else {
              msg.className = 'message error';
              msg.innerText = data.message;
            }
          };
        </script>

      {% elif page == 'register' %}
        <h2>Create Account</h2>
        <form id="registerForm">
          <div class="form-group">
            <label>Invite ID</label>
            <input type="text" id="invite_id" value="{{ invite_id_pre }}" required>
          </div>
          <div class="form-group">
            <label>Username</label>
            <input type="text" id="user_name" required>
          </div>
          <div class="form-group">
            <label>Password</label>
            <input type="password" id="reg_password" required>
          </div>
          <button type="submit">Create Account</button>
        </form>
        <div id="regMsg" class="message"></div>
        <div class="nav">
          <a href="/login">Go to Login</a>
        </div>
        <script>
          document.getElementById('registerForm').onsubmit = async (e) => {
            e.preventDefault();
            const res = await fetch('/create_user', {
              method: 'POST',
              headers: {'Content-Type': 'application/json'},
              body: JSON.stringify({
                invite_id: document.getElementById('invite_id').value,
                user_name: document.getElementById('user_name').value,
                password: document.getElementById('reg_password').value
              })
            });
            const data = await res.json();
            const msg = document.getElementById('regMsg');
            msg.style.display = 'block';
            if(res.ok) {
              msg.className = 'message';
              msg.innerText = data.message + '. Redirecting to login...';
              setTimeout(() => window.location.href = '/login', 2000);
            } else {
              msg.className = 'message error';
              msg.innerText = data.message;
            }
          };
        </script>
      {% endif %}
    </div>
  </body>
</html>
'''

@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('login_page'))
    return render_template_string(HTML_TEMPLATE, page='dashboard', username=session.get('username'))

@app.route('/login', methods=['GET'])
def login_page():
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template_string(HTML_TEMPLATE, page='login')

@app.route('/login', methods=['POST'])
def login_action():
    data = request.get_json() or {}
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({'message': 'Missing username or password'}), 400

    with get_db() as db:
        cur = db.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cur.fetchone()

    if user and check_password_hash(user['password_hash'], password):
        session['user_id'] = user['id']
        session['username'] = user['username']
        return jsonify({'message': 'Logged in successfully'}), 200
    else:
        return jsonify({'message': 'Invalid username or password'}), 401

@app.route('/register', methods=['GET'])
def register_page():
    invite_id_pre = request.args.get('invite_id', '')
    return render_template_string(HTML_TEMPLATE, page='register', invite_id_pre=invite_id_pre)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login_page'))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
