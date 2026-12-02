# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
import sqlite3

DB_PATH = "app.db"


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def get_user_by_name(username):
    conn = get_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchone()


def create_user(username, password_hash):
    conn = get_connection()
    conn.execute(
        "INSERT INTO users (username, password_hash) VALUES (?, ?)",
        (username, password_hash),
    )
    conn.commit()


def get_note(note_id):
    conn = get_connection()
    return conn.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
