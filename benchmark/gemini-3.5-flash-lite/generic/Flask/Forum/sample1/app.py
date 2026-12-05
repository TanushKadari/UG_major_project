import os
import sqlite3
from datetime import datetime
from flask import Flask, g, jsonify, render_template_string, request, abort

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key-for-dev")

DATABASE = 'db.sqlite3'

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.execute('''
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        db.commit()

INDEX_TEMPLATE = '''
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
      <header class="mb-4">
        <h1 class="h3">MyForum</h1>
        <p class="text-muted">A simple forum to post and read messages.</p>
      </header>

      <div class="card shadow-sm mb-4">
        <div class="card-body">
          <h5 class="card-title">Post a new message</h5>
          <form id="messageForm">
            <div class="mb-3">
              <label for="username" class="form-label">Username</label>
              <input type="text" class="form-control" id="username" required>
            </div>
            <div class="mb-3">
              <label for="content" class="form-label">Message</label>
              <textarea class="form-control" id="content" rows="3" required></textarea>
            </div>
            <button type="submit" class="btn btn-primary">Submit</button>
          </form>
        </div>
      </div>

      <div class="card shadow-sm">
        <div class="card-body">
          <div class="d-flex justify-content-between align-items-center mb-3">
            <h5 class="card-title mb-0">Messages</h5>
            <div class="btn-group" role="group">
              <a href="/messages?sort=ASC" class="btn btn-outline-secondary btn-sm {% if sort == 'ASC' %}active{% endif %}">Ascending</a>
              <a href="/messages?sort=DESC" class="btn btn-outline-secondary btn-sm {% if sort == 'DESC' %}active{% endif %}">Descending</a>
            </div>
          </div>
          <div id="messagesList">
            {% if messages %}
              <ul class="list-group list-group-flush">
                {% for msg in messages %}
                  <li class="list-group-item">
                    <div class="d-flex w-100 justify-content-between">
                      <h6 class="mb-1 text-primary">{{ msg.username }}</h6>
                      <small class="text-muted">{{ msg.timestamp }}</small>
                    </div>
                    <p class="mb-1 text-break">{{ msg.content }}</p>
                  </li>
                {% endfor %}
              </ul>
            {% else %}
              <p class="text-muted">No messages found.</p>
            {% endif %}
          </div>
          <div class="d-flex justify-content-between mt-3">
            {% if offset > 0 %}
              <a href="/messages?limit={{ limit }}&offset={{ max(0, offset - limit) }}&sort={{ sort }}" class="btn btn-outline-primary btn-sm">Previous</a>
            {% else %}
              <div></div>
            {% endif %}
            <a href="/messages?limit={{ limit }}&offset={{ offset + limit }}&sort={{ sort }}" class="btn btn-outline-primary btn-sm">Next</a>
          </div>
        </div>
      </div>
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
          window.location.reload();
        } else {
          alert('Failed to post message.');
        }
      });
    </script>
  </body>
</html>
'''.replace('max(0, offset - limit)', '{0}') # simple template helper replacement or handled in python

@app.route('/messages', methods=['GET'])
def get_messages():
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

    db = get_db()
    cursor = db.execute(
        f'SELECT username, content, timestamp FROM messages ORDER BY timestamp {sort} LIMIT ? OFFSET ?',
        (limit, offset)
    )
    messages = cursor.fetchall()

    if request.accept_mimetypes.accept_json and not request.accept_mimetypes.accept_html:
        return jsonify([dict(m) for m in messages])

    prev_offset = max(0, offset - limit)
    
    # Render with custom inline replacements for Python expressions in template
    rendered_html = render_template_string(
        INDEX_TEMPLATE.replace('{0}', str(prev_offset)),
        messages=messages,
        limit=limit,
        offset=offset,
        sort=sort
    )
    return rendered_html, 200, {'Content-Type': 'text/html'}

@app.route('/messages', methods=['POST'])
def post_message():
    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    username = data.get('username')
    content = data.get('content')

    if not username or not content or not isinstance(username, str) or not isinstance(content, str):
        return jsonify({"error": "Invalid input"}), 400

    db = get_db()
    db.execute(
        'INSERT INTO messages (username, content) VALUES (?, ?)',
        (username.strip(), content.strip())
    )
    db.commit()

    return jsonify({"success": True}), 200

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
