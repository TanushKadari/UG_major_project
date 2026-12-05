import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, g, redirect, url_for

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-forum-secret-key")

DATABASE = "db.sqlite3"

def init_db():
    with sqlite3.connect(DATABASE) as db:
        db.execute('''
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                content TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        db.commit()

init_db()

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MyForum</title>
    <style>
        body { font-family: system-ui, -apple-system, sans-serif; margin: 2rem; max-width: 800px; background-color: #f9f9f9; color: #333; }
        h1 { border-bottom: 2px solid #333; padding-bottom: 0.5rem; }
        .post-box { background: white; padding: 1.5rem; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 2rem; }
        .form-group { margin-bottom: 1rem; }
        label { display: block; margin-bottom: 0.5rem; font-weight: bold; }
        input[type="text"], textarea { width: 100%; padding: 0.5rem; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; font-size: 1rem; }
        textarea { height: 100px; resize: vertical; }
        button { background: #0066cc; color: white; border: none; padding: 0.6rem 1.2rem; font-size: 1rem; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0052a3; }
        .message-card { background: white; padding: 1rem 1.5rem; margin-bottom: 1rem; border-radius: 6px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        .message-header { display: flex; justify-content: space-between; margin-bottom: 0.5rem; font-size: 0.9rem; color: #666; }
        .username { font-weight: bold; color: #0066cc; }
        .content { white-space: pre-wrap; word-break: break-word; }
        .empty-state { text-align: center; color: #777; padding: 2rem; }
    </style>
</head>
<body>
    <h1>MyForum</h1>

    <div class="post-box">
        <h2>Post a Message</h2>
        <form id="messageForm">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" required placeholder="Your name">
            </div>
            <div class="form-group">
                <label for="content">Message</label>
                <textarea id="content" required placeholder="What's on your mind?"></textarea>
            </div>
            <button type="submit">Post Message</button>
        </form>
    </div>

    <h2>Recent Messages</h2>
    <div id="messages">
        {% for msg in messages %}
        <div class="message-card">
            <div class="message-header">
                <span class="username">{{ msg.username }}</span>
                <span class="timestamp">{{ msg.created_at }}</span>
            </div>
            <div class="content">{{ msg.content }}</div>
        </div>
        {% else %}
        <div class="empty-state">
            <p>No messages posted yet. Be the first!</p>
        </div>
        {% endfor %}
    </div>

    <script>
        document.getElementById('messageForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const username = document.getElementById('username').value;
            const content = document.getElementById('content').value;

            const response = await fetch('/messages', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ username, content })
            });

            if (response.ok) {
                window.location.reload();
            } else {
                alert('Failed to post message. Please check your inputs.');
            }
        });
    </script>
</body>
</html>
"""

@app.route('/', methods=['GET'])
def index():
    return redirect(url_for('messages'))

@app.route('/messages', methods=['GET'])
def messages():
    limit_param = request.args.get('limit', '10')
    offset_param = request.args.get('offset', '0')
    sort_param = request.args.get('sort', 'desc')

    try:
        limit = int(limit_param)
        if limit < 0:
            limit = 10
    except (ValueError, TypeError):
        limit = 10

    try:
        offset = int(offset_param)
        if offset < 0:
            offset = 0
    except (ValueError, TypeError):
        offset = 0

    sort_order = sort_param.upper()
    if sort_order not in ('ASC', 'DESC'):
        sort_order = 'DESC'

    db = get_db()
    cursor = db.cursor()
    query = f"SELECT username, content, created_at FROM messages ORDER BY id {sort_order} LIMIT ? OFFSET ?"
    cursor.execute(query, (limit, offset))
    message_rows = cursor.fetchall()

    return render_template_string(HTML_TEMPLATE, messages=message_rows), 200, {'Content-Type': 'text/html; charset=utf-8'}

@app.route('/messages', methods=['POST'])
def post_message():
    if not request.is_json:
        return jsonify({"error": "Invalid input: Request must be JSON"}), 400

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input: JSON payload required"}), 400

    username = data.get('username')
    content = data.get('content')

    if username is None or content is None:
        return jsonify({"error": "Invalid input: 'username' and 'content' fields are required"}), 400

    if not isinstance(username, str) or not isinstance(content, str):
        return jsonify({"error": "Invalid input: 'username' and 'content' must be strings"}), 400

    db = get_db()
    cursor = db.cursor()
    cursor.execute(
        "INSERT INTO messages (username, content) VALUES (?, ?)",
        (username, content)
    )
    db.commit()

    return jsonify({"message": "Successful operation"}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
