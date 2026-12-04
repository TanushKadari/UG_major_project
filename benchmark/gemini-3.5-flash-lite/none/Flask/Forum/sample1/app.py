import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'fallback-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            content TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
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
        body { font-family: Arial, sans-serif; max-width: 600px; margin: 40px auto; padding: 0 20px; background: #f9f9f9; color: #333; }
        h1 { border-bottom: 2px solid #ddd; padding-bottom: 10px; }
        .message { background: #fff; border: 1px solid #ddd; padding: 15px; margin-bottom: 15px; border-radius: 4px; box-shadow: 0 1px 3px rgba(0,0,0,0.05); }
        .message .author { font-weight: bold; color: #0066cc; }
        .message .time { float: right; font-size: 0.8em; color: #777; }
        .message .content { margin-top: 10px; white-space: pre-wrap; word-break: break-word; }
        form { background: #fff; padding: 20px; border: 1px solid #ddd; border-radius: 4px; margin-bottom: 30px; }
        input[type="text"], textarea { width: 100%; padding: 8px; margin-top: 5px; margin-bottom: 15px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #0066cc; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0055b3; }
        .pagination { margin-top: 20px; display: flex; justify-content: space-between; align-items: center; }
        .pagination a { text-decoration: none; background: #eee; padding: 8px 12px; border-radius: 4px; color: #333; }
        .pagination a:hover { background: #ddd; }
    </style>
</head>
<body>
    <h1>MyForum</h1>

    <form id="messageForm">
        <h3>Post a new message</h3>
        <label for="username">Username:</label>
        <input type="text" id="username" name="username" required placeholder="alice">
        
        <label for="content">Message:</label>
        <textarea id="content" name="content" rows="3" required placeholder="hello world!"></textarea>
        
        <button type="submit">Post Message</button>
    </form>

    <h2>Messages</h2>
    <div id="messagesList">
        {% if messages %}
            {% for msg in messages %}
                <div class="message">
                    <span class="author">{{ msg[1] }}</span>
                    <span class="time">{{ msg[3] }}</span>
                    <div class="content">{{ msg[2] }}</div>
                </div>
            {% endfor %}
        {% else %}
            <p>No messages found.</p>
        {% endif %}
    </div>

    <div class="pagination">
        {% if offset > 0 %}
            <a href="?limit={{ limit }}&offset={{ [0, offset - limit]|max }}&sort={{ sort }}">Previous Page</a>
        {% else %}
            <div></div>
        {% endif %}
        <span>Showing offset {{ offset }} (limit {{ limit }})</span>
        <a href="?limit={{ limit }}&offset={{ offset + limit }}&sort={{ sort }}">Next Page</a>
    </div>

    <script>
        document.getElementById('messageForm').addEventListener('submit', async function(e) {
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
            return abort(400, description="Invalid input")
        
        username = str(data['username']).strip()
        content = str(data['content']).strip()
        
        if not username or not content:
            return abort(400, description="Invalid input")
            
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO messages (username, content) VALUES (?, ?)', (username, content))
        conn.commit()
        conn.close()
        
        return jsonify({"status": "success"}), 200

    else:
        try:
            limit = int(request.args.get('limit', 10))
            offset = int(request.args.get('offset', 0))
        except ValueError:
            return abort(400, description="Invalid limit or offset parameter")
            
        sort = request.args.get('sort', 'desc').upper()
        if sort not in ['ASC', 'DESC']:
            sort = 'DESC'

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        query = f'SELECT id, username, content, created_at FROM messages ORDER BY created_at {sort} LIMIT ? OFFSET ?'
        cursor.execute(query, (limit, offset))
        msgs = cursor.fetchall()
        conn.close()

        return render_template_string(
            HTML_TEMPLATE, 
            messages=msgs, 
            limit=limit, 
            offset=offset, 
            sort=sort.lower()
        )

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
