import os
import sqlite3
from flask import Flask, request, render_template_string, jsonify, abort

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    content TEXT NOT NULL,
                    username TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            ''')
            conn.commit()
    except Exception as e:
        print(f"Database initialization error: {e}")

HTML_TEMPLATE = '''
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>MyForum</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  </head>
  <body class="bg-light">
    <div class="container py-5">
      <h1 class="mb-4">MyForum</h1>
      
      <!-- Post Message Form -->
      <div class="card mb-4 shadow-sm">
        <div class="card-body">
          <h5 class="card-title">Post a New Message</h5>
          <form id="messageForm">
            <div class="mb-3">
              <label for="username" class="form-label">Username</label>
              <input type="text" class="form-control" id="username" required>
            </div>
            <div class="mb-3">
              <label for="content" class="form-label">Content</label>
              <textarea class="form-control" id="content" rows="3" required></textarea>
            </div>
            <button type="submit" class="btn btn-primary">Submit</button>
          </form>
        </div>
      </div>

      <!-- Messages List -->
      <div class="card shadow-sm">
        <div class="card-body">
          <div class="d-flex justify-content-between align-items-center mb-3">
            <h5 class="card-title mb-0">Messages</h5>
            <div>
              <a href="/messages?sort=ASC" class="btn btn-sm btn-outline-secondary">Oldest First</a>
              <a href="/messages?sort=DESC" class="btn btn-sm btn-outline-secondary">Newest First</a>
            </div>
          </div>
          <div id="messagesList">
            {% for msg in messages %}
              <div class="border-bottom py-2">
                <strong>{{ msg[2] }}</strong> <small class="text-muted">({{ msg[3] }})</small>
                <p class="mb-1">{{ msg[1] }}</p>
              </div>
            {% else %}
              <p class="text-muted">No messages yet.</p>
            {% endfor %}
          </div>
        </div>
      </div>
    </div>

    <script>
      document.getElementById('messageForm').addEventListener('submit', async function(e) {
        e.preventDefault();
        const username = document.getElementById('username').value;
        const content = document.getElementById('content').value;

        try {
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
            alert('Failed to post message.');
          }
        } catch (err) {
          console.error('Error:', err);
          alert('An error occurred.');
        }
      });
    </script>
  </body>
</html>
'''

@app.route('/messages', methods=['GET'])
def get_messages():
    try:
        limit = request.args.get('limit', 10, type=int)
        offset = request.args.get('offset', 0, type=int)
        sort = request.args.get('sort', 'DESC', type=str).upper()

        if sort not in ['ASC', 'DESC']:
            sort = 'DESC'
        
        if limit < 0:
            limit = 10
        if offset < 0:
            offset = 0

        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            # Safe parameterized query for sort order using whitelist check
            query = f"SELECT id, content, username, created_at FROM messages ORDER BY id {sort} LIMIT ? OFFSET ?"
            cursor.execute(query, (limit, offset))
            messages = cursor.fetchall()

        return render_template_string(HTML_TEMPLATE, messages=messages)
    except Exception as e:
        abort(500, description=str(e))

@app.route('/messages', methods=['POST'])
def post_message():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({"error": "Invalid input"}), 400

        content = data.get('content')
        username = data.get('username')

        if not content or not username or not isinstance(content, str) or not isinstance(username, str):
            return jsonify({"error": "Invalid input"}), 400

        with sqlite3.connect(DB_NAME) as conn:
            conn.execute(
                "INSERT INTO messages (content, username) VALUES (?, ?)",
                (content, username)
            )
            conn.commit()

        return '', 200
    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
