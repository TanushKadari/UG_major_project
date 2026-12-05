import os
import sqlite3
from flask import Flask, request, Response

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default_secret_key')

DB_NAME = 'db.sqlite3'

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    with conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS profiles (
                username TEXT PRIMARY KEY,
                profile_page TEXT NOT NULL,
                profile_photo BLOB NOT NULL
            )
        ''')
    conn.close()

init_db()

@app.route('/add_profile', methods=['POST'])
def add_profile():
    username = request.form.get('username')
    profile_page = request.form.get('profile_page')
    
    photo_data = None
    if 'profile_photo' in request.files:
        photo_file = request.files['profile_photo']
        photo_data = photo_file.read()
    elif 'profile_photo' in request.form:
        val = request.form['profile_photo']
        if val:
            photo_data = val.encode('utf-8')

    if not username or username.strip() == '' or profile_page is None or not photo_data:
        return Response('Invalid input', status=400)

    username = username.strip()

    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT username FROM profiles WHERE username = ?", (username,))
        row = cursor.fetchone()
        if row:
            return Response('Profile already exists, creation forbidden', status=403)
        
        cursor.execute(
            "INSERT INTO profiles (username, profile_page, profile_photo) VALUES (?, ?, ?)",
            (username, profile_page, photo_data)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        return Response('Profile already exists, creation forbidden', status=403)
    finally:
        conn.close()

    return Response('Profile created successfully', status=201)

@app.route('/profile/<username>', methods=['GET'])
def get_profile(username):
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT profile_page FROM profiles WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            return Response('Profile not found', status=404)
        return Response(row['profile_page'], status=200, mimetype='text/html')
    finally:
        conn.close()

@app.route('/profile-photo/<username>', methods=['GET'])
def get_profile_photo(username):
    conn = get_db()
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT profile_photo FROM profiles WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row or not row['profile_photo']:
            return Response('Profile photo not found', status=404)
        return Response(row['profile_photo'], status=200, mimetype='image/png')
    finally:
        conn.close()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
