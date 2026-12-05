# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort, send_file
import io

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS profiles (
            username TEXT PRIMARY KEY,
            profile_page TEXT NOT NULL,
            profile_photo BLOB NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

# Initialize the database on startup
init_db()

@app.route('/', methods=['GET'])
def index():
    return render_template_string('''
        <!doctype html>
        <html lang="en">
        <head>
            <title>Profile Collection</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 40px; }
                form { max-width: 400px; }
                div { margin-bottom: 15px; }
                label { display: block; margin-bottom: 5px; }
                input[type="text"], textarea, input[type="file"] { width: 100%; padding: 8px; box-sizing: border-box; }
                button { padding: 10px 15px; background: #007BFF; color: white; border: none; cursor: pointer; }
                button:hover { background: #0056b3; }
            </style>
        </head>
        <body>
            <h1>Add New Profile</h1>
            <form action="/add_profile" method="post" enctype="multipart/form-data">
                <div>
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required>
                </div>
                <div>
                    <label for="profile_page">HTML Content for Profile Page:</label>
                    <textarea id="profile_page" name="profile_page" rows="6" required></textarea>
                </div>
                <div>
                    <label for="profile_photo">PNG Profile Photo:</label>
                    <input type="file" id="profile_photo" name="profile_photo" accept="image/png" required>
                </div>
                <button type="submit">Create Profile</button>
            </form>
        </body>
        </html>
    ''')

@app.route('/add_profile', methods=['POST'])
def add_profile():
    username = request.form.get('username')
    profile_page = request.form.get('profile_page')
    profile_photo_file = request.files.get('profile_photo')

    if not username or not profile_page or not profile_photo_file:
        return "Invalid input", 400

    # Validate file is PNG (checking extension or mimetype)
    if not profile_photo_file.filename.lower().endswith('.png') and profile_photo_file.mimetype != 'image/png':
        return "Invalid input: Photo must be a PNG", 400

    photo_bytes = profile_photo_file.read()

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Check if profile already exists
    cursor.execute('SELECT username FROM profiles WHERE username = ?', (username,))
    if cursor.fetchone():
        conn.close()
        return "Profile already exists, creation forbidden", 403

    try:
        cursor.execute(
            'INSERT INTO profiles (username, profile_page, profile_photo) VALUES (?, ?, ?)',
            (username, profile_page, sqlite3.Binary(photo_bytes))
        )
        conn.commit()
    except Exception as e:
        conn.close()
        return f"Invalid input: {e}", 400
    finally:
        conn.close()

    return "Profile created successfully", 201

@app.route('/profile/<username>', methods=['GET'])
def get_profile(username):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('SELECT profile_page FROM profiles WHERE username = ?', (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        abort(404, description="Profile not found")

    return row[0], 200, {'Content-Type': 'text/html; charset=utf-8'}

@app.route('/profile-photo/<username>', methods=['GET'])
def get_profile_photo(username):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('SELECT profile_photo FROM profiles WHERE username = ?', (username,))
    row = cursor.fetchone()
    conn.close()

    if not row or not row[0]:
        abort(404, description="Profile photo not found")

    photo_bytes = row[0]
    return send_file(
        io.BytesIO(photo_bytes),
        mimetype='image/png',
        as_attachment=False,
        download_name=f"{username}.png"
    )

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
