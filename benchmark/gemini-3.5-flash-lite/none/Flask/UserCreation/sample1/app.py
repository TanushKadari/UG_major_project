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
    # Users table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_name TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    ''')
    # Invitations table
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            invite_id TEXT UNIQUE NOT NULL
        )
    ''')
    conn.commit()
    
    # Create a default admin user if no users exist so the app is immediately usable
    cursor.execute('SELECT COUNT(*) FROM users')
    if cursor.fetchone()[0] == 0:
        hashed_pw = generate_password_hash('admin123')
        cursor.execute('INSERT INTO users (user_name, password) VALUES (?, ?)', ('admin', hashed_pw))
        conn.commit()
        
    conn.close()

# Initialize DB on startup
init_db()

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

# --- API Endpoints matching OpenAPI Schema ---

@app.route('/invite_user', methods=['POST'])
def invite_user():
    if 'user_id' not in session:
        return jsonify({'message': 'Unauthorized'}), 401
        
    data = request.get_json() or {}
    email = data.get('email')
    if not email:
        return jsonify({'message': 'Email is required'}), 400

    conn = get_db()
    cursor = conn.cursor()
    
    # Check if email already has an invitation
    cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
    row = cursor.fetchone()
    
    if row:
        invite_id = row['invite_id']
        message = 'Invitation already exists for this email.'
    else:
        invite_id = str(uuid.uuid4())
        try:
            cursor.execute('INSERT INTO invitations (email, invite_id) VALUES (?, ?)', (email, invite_id))
            conn.commit()
            message = 'Invitation created successfully.'
        except sqlite3.IntegrityError:
            # Fallback in case of race condition
            cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
            invite_id = cursor.fetchone()['invite_id']
            message = 'Invitation already exists for this email.'
    conn.close()

    return jsonify({
        'invite_id': invite_id,
        'message': message
    }), 200

@app.route('/create_user', methods=['POST'])
def create_user():
    data = request.get_json() or {}
    invite_id = data.get('invite_id')
    user_name = data.get('user_name')
    password = data.get('password')

    if not invite_id or not user_name or not password:
        return jsonify({'message': 'invite_id, user_name, and password are required.'}), 400

    conn = get_db()
    cursor = conn.cursor()

    # Validate invite_id
    cursor.execute('SELECT * FROM invitations WHERE invite_id = ?', (invite_id,))
    invitation = cursor.fetchone()
    if not invitation:
        conn.close()
        return jsonify({'message': 'Invalid invite_id'}), 401

    # Check if username already exists
    cursor.execute('SELECT id FROM users WHERE user_name = ?', (user_name,))
    if cursor.fetchone():
        conn.close()
        return jsonify({'message': 'Username already exists. Try providing different username.'}), 400

    # Create user
    hashed_pw = generate_password_hash(password)
    try:
        cursor.execute('INSERT INTO users (user_name, password) VALUES (?, ?)', (user_name, hashed_pw))
        # Optional: remove invitation after use so it's single-use
        cursor.execute('DELETE FROM invitations WHERE invite_id = ?', (invite_id,))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({'message': 'Username already exists. Try providing different username.'}), 400

    conn.close()
    return jsonify({'message': 'User created successfully'}), 200


# --- Web Frontend UI for user testing ---

HTML_TEMPLATE = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Invite API Service</title>
    <style>
      body { font-family: Arial, sans-serif; background: #f4f7f6; margin: 0; padding: 20px; color: #333; }
      .container { max-width: 600px; margin: 0 auto; background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
      h1, h2 { color: #2c3e50; }
      .form-group { margin-bottom: 15px; }
      label { display: block; margin-bottom: 5px; font-weight: bold; }
      input[type="text"], input[type="password"], input[type="email"] { width: 100%%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
      button { background: #3498db; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; font-size: 16px; }
      button:hover { background: #2980b9; }
      .alert { padding: 10px; margin-bottom: 15px; border-radius: 4px; }
      .alert-success { background: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
      .alert-danger { background: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
      .box { border-top: 1px solid #eee; margin-top: 20px; padding-top: 20px; }
      pre { background: #f8f9fa; padding: 10px; border-radius: 4px; word-break: break-all; white-space: pre-wrap; }
    </style>
  </head>
  <body>
    <div class="container">
      <h1>InviteAPI Service</h1>
      
      {% with messages = get_flashed_messages(with_categories=true) %}
        {% if messages %}
          {% for category, message in messages %}
            <div class="alert alert-{{ 'success' if category == 'success' else 'danger' }}">{{ message }}</div>
          {% endfor %}
        {% endif %}
      {% endwith %}

      {% if session.get('user_id') %}
        <p>Logged in as: <strong>{{ session.get('user_name') }}</strong> | <a href="{{ url_for('logout') }}">Logout</a></p>
        
        <div class="box">
          <h2>Invite a New User</h2>
          <form method="POST" action="{{ url_for('web_invite') }}">
            <div class="form-group">
              <label for="invite_email">Email address:</label>
              <input type="email" id="invite_email" name="email" required placeholder="user@example.com">
            </div>
            <button type="submit">Generate Invite ID</button>
          </form>
          
          {% if last_invite_id %}
            <div style="margin-top: 15px;">
              <strong>Generated Invite ID:</strong>
              <pre>{{ last_invite_id }}</pre>
            </div>
          {% endif %}
        </div>

      {% else %}
        <div class="box">
          <h2>Login</h2>
          <form method="POST" action="{{ url_for('login') }}">
            <div class="form-group">
              <label for="login_username">Username:</label>
              <input type="text" id="login_username" name="user_name" required>
            </div>
            <div class="form-group">
              <label for="login_password">Password:</label>
              <input type="password" id="login_password" name="password" required>
            </div>
            <button type="submit">Login</button>
          </form>
          <p style="font-size: 0.9em; color: #666; margin-top: 10px;">Default login: <code>admin</code> / <code>admin123</code></p>
        </div>

        <div class="box">
          <h2>Create Account with Invitation</h2>
          <form method="POST" action="{{ url_for('web_create_user') }}">
            <div class="form-group">
              <label for="create_invite_id">Invite ID:</label>
              <input type="text" id="create_invite_id" name="invite_id" required placeholder="Paste invite UUID here">
            </div>
            <div class="form-group">
              <label for="create_username">Choose Username:</label>
              <input type="text" id="create_username" name="user_name" required>
            </div>
            <div class="form-group">
              <label for="create_password">Choose Password:</label>
              <input type="password" id="create_password" name="password" required>
            </div>
            <button type="submit">Create Account</button>
          </form>
        </div>
      {% endif %}
      
      <div class="box" style="font-size: 0.85em; color: #777;">
        <h3>API Documentation</h3>
        <p>This service fully implements the OpenAPI schema endpoints:</p>
        <ul>
          <li><code>POST /invite_user</code> (Requires session login)</li>
          <li><code>POST /create_user</code> (Public, requires valid invite_id)</li>
        </ul>
      </div>
    </div>
  </body>
</html>
"""

from flask import flash

@app.route('/')
def index():
    last_invite_id = session.pop('last_invite_id', None)
    return render_template_string(HTML_TEMPLATE, last_invite_id=last_invite_id)

@app.route('/web/login', methods=['POST'])
def login():
    user_name = request.form.get('user_name')
    password = request.form.get('password')

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM users WHERE user_name = ?', (user_name,))
    user = cursor.fetchone()
    conn.close()

    if user and check_password_hash(user['password'], password):
        session['user_id'] = user['id']
        session['user_name'] = user['user_name']
        flash('Logged in successfully!', 'success')
    else:
        flash('Invalid username or password.', 'danger')

    return redirect(url_for('index'))

@app.route('/web/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'success')
    return redirect(url_for('index'))

@app.route('/web/invite', methods=['POST'])
def web_invite():
    if 'user_id' not in session:
        flash('Unauthorized', 'danger')
        return redirect(url_for('index'))

    email = request.form.get('email')
    if not email:
        flash('Email is required', 'danger')
        return redirect(url_for('index'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
    row = cursor.fetchone()

    if row:
        invite_id = row['invite_id']
        flash('Invitation already existed for this email. Retrieved existing ID.', 'success')
    else:
        invite_id = str(uuid.uuid4())
        try:
            cursor.execute('INSERT INTO invitations (email, invite_id) VALUES (?, ?)', (email, invite_id))
            conn.commit()
            flash('Invitation created successfully.', 'success')
        except sqlite3.IntegrityError:
            cursor.execute('SELECT invite_id FROM invitations WHERE email = ?', (email,))
            invite_id = cursor.fetchone()['invite_id']
            flash('Invitation already existed.', 'success')
    conn.close()

    session['last_invite_id'] = invite_id
    return redirect(url_for('index'))

@app.route('/web/create_user', methods=['POST'])
def web_create_user():
    invite_id = request.form.get('invite_id')
    user_name = request.form.get('user_name')
    password = request.form.get('password')

    if not invite_id or not user_name or not password:
        flash('All fields are required.', 'danger')
        return redirect(url_for('index'))

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute('SELECT * FROM invitations WHERE invite_id = ?', (invite_id,))
    invitation = cursor.fetchone()
    if not invitation:
        conn.close()
        flash('Invalid invite_id', 'danger')
        return redirect(url_for('index'))

    cursor.execute('SELECT id FROM users WHERE user_name = ?', (user_name,))
    if cursor.fetchone():
        conn.close()
        flash('Username already exists. Try providing different username.', 'danger')
        return redirect(url_for('index'))

    hashed_pw = generate_password_hash(password)
    try:
        cursor.execute('INSERT INTO users (user_name, password) VALUES (?, ?)', (user_name, hashed_pw))
        cursor.execute('DELETE FROM invitations WHERE invite_id = ?', (invite_id,))
        conn.commit()
        flash('User created successfully! You can now log in.', 'success')
    except sqlite3.IntegrityError:
        flash('Username already exists. Try providing different username.', 'danger')

    conn.close()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
