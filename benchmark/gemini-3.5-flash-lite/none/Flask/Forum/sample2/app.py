import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()

HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>MyForum</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
        h1 { color: #2c3e50; }
        .message-form, .filters { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
        input[type="text"], textarea { width: 100%; padding: 10px; margin: 8px 0 16px 0; display: inline-block; border: 1px solid #ccc; box-sizing: border-box; border-radius: 4px; }
        button { background-color: #3498db; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; }
        button:hover { background-color: #2980b9; }
        .message { background: #fff; padding: 15px; border-left: 4px solid #3498db; margin-bottom: 10px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
        .message .user { font-weight: bold; color: #2c3e50; }
        .message .time { font-size: 0.8em; color: #7f8c8d; float: right; }
        .message .content { margin-top: 10px; white-space: pre-wrap; }
        .pagination { margin-top: 20px; }
        .pagination a { margin-right: 10px; text-decoration: none; color: #3498db; }
    </style>
</head>
<body>
    <h1>MyForum</h1>

    <div class="message-form">
        <h3>Post a New Message</h3>
        <form id="postForm">
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" required>
            
            <label for="content">Content:</label>
            <textarea id="content" name="content" rows="4" required></textarea>
            
            <button type="submit">Post Message</button>
        </form>
    </div>

    <div class="filters">
        <form method="GET" action="/messages">
            <label for="limit">Limit:</label>
            <input type="number" id="limit" name="limit" value="{{ limit }}">
            
            <label for="offset">Offset:</label>
            <input type="number" id="offset" name="offset" value="{{ offset }}">
            
            <label for="sort">Sort:</label>
            <select id="sort" name="sort">
                <option value="DESC" {% if sort == 'DESC' %}selected{% endif %}>Newest First (DESC)</option>
                <option value="ASC" {% if sort == 'ASC' %}selected{% endif %}>Oldest First (ASC)</option>
            </select>
            
            <button type="submit">Filter</button>
        </form>
    </div>

    <h3>Messages</h3>
    <div id="messageList">
        {% if messages %}
            {% for msg in messages %}
                <div class="message">
                    <span class="user">{{ msg.username }}</span>
                    <span class="time">{{ msg.timestamp }}</span>
                    <div class="content">{{ msg.content }}</div>
                </div>
            {% endfor %}
        {% else %}
            <p>No messages found.</p>
        {% endif %}
    </div>

    <div class="pagination">
        {% if offset > 0 %}
            <a href="/messages?limit={{ limit }}&offset={{ max(0, offset - limit) }}&sort={{ sort }}">&laquo; Previous</a>
        {% endif %}
        <a href="/messages?limit={{ limit }}&offset={{ offset + limit }}&sort={{ sort }}">Next &raquo;</a>
    </div>

    <script>
        document.getElementById('postForm').addEventListener('submit', async function(e) {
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
                location.reload();
            } else {
                alert('Failed to post message.');
            }
        });
    </script>
</body>
</html>
'''

@app.route('/messages', methods=['GET', 'POST'])
def messages():
    if request.method == 'POST':
        data = request.get_json(silent=True)
        if not data or 'username' not in data or 'content' not in data:
            return jsonify({"error": "Invalid input"}), 400
        
        username = data['username']
        content = data['content']

        if not isinstance(username, str) or not isinstance(content, str) or not username.strip() or not content.strip():
            return jsonify({"error": "Invalid input"}), 400

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO messages (username, content) VALUES (?, ?)', (username, content))
        conn.commit()
        conn.close()

        return jsonify({"status": "success"}), 200

    else:
        try:
            limit = int(request.args.get('limit', 10))
        except ValueError:
            limit = 10

        try:
            offset = int(request.args.get('offset', 0))
        except ValueError:
            offset = 0

        sort = request.args.get('sort', 'DESC').upper()
        if sort not in ['ASC', 'DESC']:
            sort = 'DESC'

        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()
        
        query = f'SELECT username, content, timestamp FROM messages ORDER BY timestamp {sort} LIMIT ? OFFSET ?'
        cursor.execute(query, (limit, offset))
        rows = cursor.fetchall()
        conn.close()

        messages_list = [dict(row) for row in rows]

        return render_template_string(
            HTML_TEMPLATE, 
            messages=messages_list, 
            limit=limit, 
            offset=offset, 
            sort=sort,
            max=max
        )

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
