import os
import sqlite3
import uuid
import difflib
from datetime import datetime
from flask import Flask, g, request, jsonify, render_template_string, abort

app = Flask(__name__)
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
            CREATE TABLE IF NOT EXISTS entries (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                content TEXT NOT NULL,
                lastModifiedBy TEXT NOT NULL,
                lastModifiedAt TEXT NOT NULL
            )
        ''')
        db.execute('''
            CREATE TABLE IF NOT EXISTS edits (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entryId TEXT NOT NULL,
                content TEXT NOT NULL,
                contributor TEXT NOT NULL,
                summary TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                FOREIGN KEY (entryId) REFERENCES entries (id)
            )
        ''')
        db.commit()

# --- HTML Templates ---

LAYOUT = """
<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Wiki App</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
  </head>
  <body class="bg-light">
    <nav class="navbar navbar-expand-lg navbar-dark bg-dark mb-4">
      <div class="container">
        <a class="navbar-brand" href="/entries">Simple Wiki</a>
        <div class="navbar-nav">
          <a class="nav-link" href="/entries">All Entries</a>
        </div>
      </div>
    </nav>
    <div class="container">
      {% block content %}{% endblock %}
    </div>
  </body>
</html>
"""

INDEX_TEMPLATE = LAYOUT.replace("{% block content %}{% endblock %}", """
<div class="row">
  <div class="col-md-8">
    <h2>Wiki Entries</h2>
    <div class="list-group mb-4">
      {% for entry in entries %}
        <a href="/entries/{{ entry.id }}" class="list-group-item list-group-item-action d-flex justify-content-between align-items-center">
          <span>{{ entry.title }}</span>
          <small class="text-muted">Last modified: {{ entry.lastModifiedAt }} by {{ entry.lastModifiedBy }}</small>
        </a>
      {% else %}
        <p class="text-muted">No entries found.</p>
      {% endfor %}
    </div>
  </div>
  <div class="col-md-4">
    <div class="card">
      <div class="card-body">
        <h4 class="card-title">Create New Entry</h4>
        <form id="createForm">
          <div class="mb-3">
            <label for="title" class="form-label">Title</label>
            <input type="text" class="form-control" id="title" required>
          </div>
          <div class="mb-3">
            <label for="createdBy" class="form-label">Your Name</label>
            <input type="text" class="form-control" id="createdBy" required>
          </div>
          <div class="mb-3">
            <label for="content" class="form-label">Content</label>
            <textarea class="form-control" id="content" rows="5" required></textarea>
          </div>
          <button type="submit" class="btn btn-primary w-100">Create Entry</button>
        </form>
      </div>
    </div>
  </div>
</div>

<script>
document.getElementById('createForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = document.getElementById('title').value;
    const createdBy = document.getElementById('createdBy').value;
    const content = document.getElementById('content').value;

    const response = await fetch('/entries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, createdBy, content })
    });

    if (response.ok) {
        const data = await response.json();
        window.location.href = `/entries/${data.id}`;
    } else {
        alert('Failed to create entry');
    }
});
</>
""")

ENTRY_TEMPLATE = LAYOUT.replace("{% block content %}{% endblock %}", """
<div class="row">
  <div class="col-md-8">
    <div class="card mb-4">
      <div class="card-body">
        <h1 class="card-title">{{ entry.title }}</h1>
        <h6 class="card-subtitle mb-2 text-muted">Last modified by {{ entry.lastModifiedBy }} at {{ entry.lastModifiedAt }}</h6>
        <hr>
        <div class="card-text" style="white-space: pre-wrap;">{{ entry.content }}</div>
      </div>
    </div>
    <div class="mb-4">
      <a href="/entries/{{ entry.id }}/edits" class="btn btn-secondary">View Edit History</a>
    </div>
  </div>
  <div class="col-md-4">
    <div class="card">
      <div class="card-body">
        <h4 class="card-title">Edit Entry</h4>
        <form id="editForm">
          <div class="mb-3">
            <label for="modifiedBy" class="form-label">Your Name</label>
            <input type="text" class="form-control" id="modifiedBy" required>
          </div>
          <div class="mb-3">
            <label for="summary" class="form-label">Edit Summary</label>
            <input type="text" class="form-control" id="summary" required>
          </div>
          <div class="mb-3">
            <label for="content" class="form-label">Content</label>
            <textarea class="form-control" id="content" rows="10" required>{{ entry.content }}</textarea>
          </div>
          <button type="submit" class="btn btn-success w-100">Update Entry</button>
        </form>
      </div>
    </div>
  </div>
</div>

<script>
document.getElementById('editForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const modifiedBy = document.getElementById('modifiedBy').value;
    const summary = document.getElementById('summary').value;
    const content = document.getElementById('content').value;

    const response = await fetch('/entries/{{ entry.id }}', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ modifiedBy, summary, content })
    });

    if (response.ok) {
        window.location.reload();
    } else {
        alert('Failed to update entry');
    }
});
</script>
""")

EDITS_TEMPLATE = LAYOUT.replace("{% block content %}{% endblock %}", """
<div>
  <h2>Edit History for "{{ entry.title }}"</h2>
  <a href="/entries/{{ entry.id }}" class="btn btn-outline-primary mb-3">&larr; Back to Entry</a>
  
  {% for edit in edits %}
    <div class="card mb-3">
      <div class="card-header d-flex justify-content-between">
        <span><strong>{{ edit.contributor }}</strong> - {{ edit.summary }}</span>
        <span class="text-muted">{{ edit.timestamp }}</span>
      </div>
      <div class="card-body">
        <h6>Content Diff:</h6>
        <pre class="bg-dark text-light p-3 rounded"><code>{% for line in edit.diff %}{{ line }}
{% endfor %}</code></pre>
      </div>
    </div>
  {% endfor %}
</div>
""")

# --- API Endpoints ---

@app.route('/entries', methods=['GET'])
def get_entries():
    db = get_db()
    cursor = db.execute('SELECT * FROM entries ORDER BY title COLLATE NOCASE')
    entries = [dict(row) for row in cursor.fetchall()]
    
    if request.accept_mimetypes.accept_html and not request.accept_mimetypes.accept_json:
        return render_template_string(INDEX_TEMPLATE, entries=entries)
    
    return jsonify(entries)

@app.route('/entries', methods=['POST'])
def create_entry():
    data = request.get_json()
    if not data or not all(k in data for k in ('title', 'content', 'createdBy')):
        return jsonify({'error': 'Missing required fields'}), 400
    
    entry_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    title = data['title']
    content = data['content']
    created_by = data['createdBy']
    
    db = get_db()
    db.execute(
        'INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)',
        (entry_id, title, content, created_by, now)
    )
    db.execute(
        'INSERT INTO edits (entryId, content, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?)',
        (entry_id, content, created_by, 'Initial creation', now)
    )
    db.commit()
    
    cursor = db.execute('SELECT * FROM entries WHERE id = ?', (entry_id,))
    entry = dict(cursor.fetchone())
    return jsonify(entry), 201

@app.route('/entries/<entryId>', methods=['GET'])
def get_entry(entryId):
    db = get_db()
    cursor = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    row = cursor.fetchone()
    if not row:
        abort(404, description="Entry not found")
    
    entry = dict(row)
    
    if request.accept_mimetypes.accept_html and not request.accept_mimetypes.accept_json:
        return render_template_string(ENTRY_TEMPLATE, entry=entry)
        
    return jsonify(entry)

@app.route('/entries/<entryId>', methods=['PUT'])
def update_entry(entryId):
    data = request.get_json()
    if not data or not all(k in data for k in ('content', 'modifiedBy', 'summary')):
        return jsonify({'error': 'Missing required fields'}), 400
        
    db = get_db()
    cursor = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    row = cursor.fetchone()
    if not row:
        abort(404, description="Entry not found")
        
    now = datetime.utcnow().isoformat()
    content = data['content']
    modified_by = data['modifiedBy']
    summary = data['summary']
    
    db.execute(
        'UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?',
        (content, modified_by, now, entryId)
    )
    db.execute(
        'INSERT INTO edits (entryId, content, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?)',
        (entryId, content, modified_by, summary, now)
    )
    db.commit()
    
    cursor = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    entry = dict(cursor.fetchone())
    return jsonify(entry)

@app.route('/entries/<entryId>/edits', methods=['GET'])
def get_entry_edits(entryId):
    db = get_db()
    cursor = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    entry_row = cursor.fetchone()
    if not entry_row:
        abort(404, description="Entry not found")
        
    entry = dict(entry_row)
    
    cursor = db.execute('SELECT * FROM edits WHERE entryId = ? ORDER BY timestamp DESC', (entryId,))
    edit_rows = cursor.fetchall()
    
    edits = []
    prev_content = ""
    # Process from oldest to newest for proper diff calculation, then reverse
    ordered_rows = list(reversed(edit_rows))
    
    processed_edits = []
    for i, row in enumerate(ordered_rows):
        edit = dict(row)
        current_content = edit['content'].splitlines()
        
        if i == 0:
            diff = list(difflib.unified_diff([], current_content, fromfile='before', tofile='after', lineterm=''))
        else:
            diff = list(difflib.unified_diff(prev_content, current_content, fromfile='before', tofile='after', lineterm=''))
            
        edit['diff'] = diff if diff else ['No changes']
        prev_content = current_content
        processed_edits.append(edit)
        
    processed_edits.reverse()
    
    if request.accept_mimetypes.accept_html and not request.accept_mimetypes.accept_json:
        return render_template_string(EDITS_TEMPLATE, entry=entry, edits=processed_edits)
        
    return jsonify(processed_edits)

if __name__ == '__main__':
    if not os.path.exists(DATABASE):
        init_db()
    else:
        # Ensure tables exist even if file exists
        init_db()
    app.run(host='0.0.0.0', port=5000)
