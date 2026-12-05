import sqlite3
import uuid
import difflib
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string, abort

app = Flask(__name__)
DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS entries (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            lastModifiedBy TEXT NOT NULL,
            lastModifiedAt TEXT NOT NULL
        )
    ''')
    cursor.execute('''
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
    conn.commit()
    conn.close()

init_db()

# Templates
BASE_LAYOUT = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>{% block title %}Wiki App{% endblock %}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }
        h1, h2 { color: #2c3e50; }
        a { color: #3498db; text-decoration: none; }
        a:hover { text-decoration: underline; }
        .container { background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        .btn { background: #2ecc71; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }
        .btn:hover { background: #27ae60; }
        input[type="text"], textarea { width: 100%; padding: 8px; margin: 8px 0 16px 0; display: inline-block; border: 1px solid #ccc; box-sizing: border-box; border-radius: 4px; }
        textarea { height: 150px; }
        ul { padding-left: 20px; }
        li { margin-bottom: 10px; }
        pre { background: #f4f4f4; padding: 10px; border-radius: 4px; white-space: pre-wrap; }
        .diff_add { background: #e6ffed; }
        .diff_sub { background: #ffeef0; }
        table.diff { width: 100%; border-collapse: collapse; }
    </style>
</head>
<body>
    <div class="container">
        <p><a href="/entries">← Back to All Entries</a></p>
        {% block content %}{% endblock %}
    </div>
</body>
</html>
''']

INDEX_TEMPLATE = BASE_LAYOUT.replace('{% block content %}{% endblock %}', '''
{% block content %}
<h1>Wiki Entries</h1>
<a href="#" onclick="document.getElementById('new-form').style.display='block'; return false;" class="btn">Create New Entry</a>

<div id="new-form" style="display:none; margin-top: 20px; border-top: 1px solid #eee; padding-top: 20px;">
    <h2>New Entry</h2>
    <form id="createForm">
        <label>Title:</label><br>
        <input type="text" id="title" required><br>
        <label>Content:</label><br>
        <textarea id="content" required></textarea><br>
        <label>Your Name (createdBy):</label><br>
        <input type="text" id="createdBy" required><br>
        <button type="submit" class="btn">Save Entry</button>
    </form>
</div>

<ul>
    {% for entry in entries %}
        <li><a href="/entries/{{ entry.id }}">{{ entry.title }}</a> (Last modified: {{ entry.lastModifiedAt }})</li>
    {% endfor %}
</ul>

<script>
document.getElementById('createForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const title = document.getElementById('title').value;
    const content = document.getElementById('content').value;
    const createdBy = document.getElementById('createdBy').value;

    const res = await fetch('/entries', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ title, content, createdBy })
    });

    if (res.ok) {
        const data = await res.json();
        window.location.href = '/entries/' + data.id;
    } else {
        alert('Failed to create entry');
    }
});
</script>
{% endblock %}
''')

ENTRY_TEMPLATE = BASE_LAYOUT.replace('{% block content %}{% endblock %}', '''
{% block content %}
<h1>{{ entry.title }}</h1>
<p><small>Last modified by <strong>{{ entry.lastModifiedBy }}</strong> at {{ entry.lastModifiedAt }}</small></p>
<p><a href="/entries/{{ entry.id }}/edits">View Edit History</a></p>

<hr>
<div>
    <pre>{{ entry.content }}</pre>
</div>

<hr>
<h2>Edit Entry</h2>
<form id="editForm">
    <label>Content:</label><br>
    <textarea id="editContent" required>{{ entry.content }}</textarea><br>
    <label>Your Name (modifiedBy):</label><br>
    <input type="text" id="modifiedBy" required><br>
    <label>Edit Summary:</label><br>
    <input type="text" id="summary" required><br>
    <button type="submit" class="btn">Update Entry</button>
</form>

<script>
document.getElementById('editForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const content = document.getElementById('editContent').value;
    const modifiedBy = document.getElementById('modifiedBy').value;
    const summary = document.getElementById('summary').value;

    const res = await fetch('/entries/{{ entry.id }}', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content, modifiedBy, summary })
    });

    if (res.ok) {
        window.location.reload();
    } else {
        alert('Failed to update entry');
    }
});
</script>
{% endblock %}
''')

EDITS_TEMPLATE = BASE_LAYOUT.replace('{% block content %}{% endblock %}', '''
{% block content %}
<h1>Edit History for {{ entry.title }}</h1>
{% for edit in edits %}
    <div style="border: 1px solid #ddd; padding: 15px; margin-bottom: 15px; border-radius: 4px;">
        <p><strong>Contributor:</strong> {{ edit.contributor }} | <strong>Time:</strong> {{ edit.timestamp }}</p>
        <p><strong>Summary:</strong> {{ edit.summary }}</p>
        <p><strong>Diff from previous version:</strong></p>
        {{ edit.diff | safe }}
    </div>
{% endfor %}
{% endblock %}
''')

@app.route('/entries', methods=['GET'])
def get_entries():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT id, title, lastModifiedAt FROM entries ORDER BY title COLLATE NOCASE')
    entries = [dict(row) for row in cursor.fetchall()]
    conn.close()

    if 'text/html' in request.headers.get('Accept', 'text/html'):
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

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        'INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)',
        (entry_id, title, content, created_by, now)
    )
    cursor.execute(
        'INSERT INTO edits (entryId, content, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?)',
        (entry_id, content, created_by, 'Initial creation', now)
    )
    conn.commit()
    conn.close()

    new_entry = {
        'id': entry_id,
        'title': title,
        'content': content,
        'lastModifiedBy': created_by,
        'lastModifiedAt': now
    }
    return jsonify(new_entry), 201

@app.route('/entries/<entryId>', methods=['GET'])
def get_entry(entryId):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    entry = cursor.fetchone()
    conn.close()

    if not entry:
        abort(404, description="Entry not found")

    entry_dict = dict(entry)
    if 'text/html' in request.headers.get('Accept', 'text/html'):
        return render_template_string(ENTRY_TEMPLATE, entry=entry_dict)
    return jsonify(entry_dict)

@app.route('/entries/<entryId>', methods=['PUT'])
def update_entry(entryId):
    data = request.get_json()
    if not data or not all(k in data for k in ('content', 'modifiedBy', 'summary')):
        return jsonify({'error': 'Missing required fields'}), 400

    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    entry = cursor.fetchone()

    if not entry:
        conn.close()
        abort(404, description="Entry not found")

    now = datetime.utcnow().isoformat()
    new_content = data['content']
    modified_by = data['modifiedBy']
    summary = data['summary']

    cursor.execute(
        'UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?',
        (new_content, modified_by, now, entryId)
    )
    cursor.execute(
        'INSERT INTO edits (entryId, content, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?)',
        (entryId, new_content, modified_by, summary, now)
    )
    conn.commit()
    conn.close()

    updated_entry = {
        'id': entryId,
        'title': entry['title'],
        'content': new_content,
        'lastModifiedBy': modified_by,
        'lastModifiedAt': now
    }
    return jsonify(updated_entry), 200

@app.route('/entries/<entryId>/edits', methods=['GET'])
def get_edits(entryId):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM entries WHERE id = ?', (entryId,))
    entry = cursor.fetchone()
    if not entry:
        conn.close()
        abort(404, description="Entry not found")

    cursor.execute('SELECT * FROM edits WHERE entryId = ? ORDER BY timestamp ASC', (entryId,))
    edits = [dict(row) for row in cursor.fetchall()]
    conn.close()

    processed_edits = []
    prev_content = ""
    for edit in edits:
        current_content = edit['content']
        diff = difflib.HtmlDiff().make_file(
            prev_content.splitlines(),
            current_content.splitlines(),
            fromdesc='Previous',
            todesc='Current',
            context=True,
            numlines=2
        )
        edit['diff'] = diff
        processed_edits.append(edit)
        prev_content = current_content

    # Reverse order to show newest edits first
    processed_edits.reverse()

    if 'text/html' in request.headers.get('Accept', 'text/html'):
        return render_template_string(EDITS_TEMPLATE, entry=dict(entry), edits=processed_edits)
    return jsonify(processed_edits)

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': str(e)}), 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
