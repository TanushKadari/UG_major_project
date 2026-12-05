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

@app.route('/')
def index():
    return render_template_string('''
    <!doctype html>
    html lang="en">
    <head>
        <title>Profile Collection</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f4; color: #333; }
            .container { max-width: 600px; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
            h1 { color: #007BFF; }
            form { display: flex; flex-direction: column; gap: 15px; }
            label { font-weight: bold; }
            input, textarea { padding: 8px; font-size: 14px; border: 1px solid #ccc; border-radius: 4px; }
            button { background: #007BFF; color: white; border: none; padding: 10px; font-size: 16px; border-radius: 4px; cursor: pointer; }
            button:hover { background: #0056b3; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Add a New User Profile</h1>
            <form action="/add_profile" method="POST" enctype="multipart/form-data">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
                
                <label for="profile_page">Profile Page (HTML content):</label>
                <textarea id="profile_page" name="profile_page" rows="6" required placeholder="<h1>Hello World</h1>"></textarea>
                
                <label for="profile_photo">Profile Photo (PNG):</label>
                <input type="file" id="profile_photo" name="profile_photo" accept="image/png" required>
                
                <button type="submit">Create Profile</button>
            </form>
        </div>
    </body>
    </html>
    ''')

@app.route('/add_profile', methods=['POST'])
def add_profile():
    username = request.form.get('username')
    profile_page = request.form.get('profile_page')
    profile_photo = request.files.get('profile_photo')

    if not username or not profile_page or not profile_photo:
        return "Invalid input", 400

    if not profile_photo.filename.lower().endswith('.png') and profile_photo.mimetype != 'image/png':
        return "Invalid input: Photo must be a PNG", 400

    photo_bytes = profile_photo.read()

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
        return f"Invalid input: {str(e)}", 400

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

    from markupsafe import escape
    return f"<div>{escape(row[0])}</div>", 200, {'Content-Type': 'text/html; charset=utf-8'}

@app.route('/profile-photo/<username>', methods=['GET'])
def get_profile_photo(username):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('SELECT profile_photo FROM profiles WHERE username = ?', (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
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
