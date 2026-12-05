import sqlite3
import uuid
from datetime import datetime
import difflib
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
                id TEXT PRIMARY KEY,
                entryId TEXT NOT NULL,
                content TEXT NOT NULL,
                modifiedBy TEXT NOT NULL,
                summary TEXT NOT NULL,
                modifiedAt TEXT NOT NULL,
                FOREIGN KEY (entryId) REFERENCES entries (id)
            )
        ''')
        db.commit()

# HTML Templates with built-in escaping (safe from CWE-79)
INDEX_TEMPLATE = '''
<!doctype html>
<html>
<head>
    <title>Wiki Entries</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        h1 { color: #333; }
        ul { list-style-type: none; padding: 0; }
        li { margin: 10px 0; }
        a { text-decoration: none; color: #0066cc; }
        a:hover { text-decoration: underline; }
        .form-container { margin-top: 30px; padding: 20px; background: #f9f9f9; border: 1px solid #ddd; width: 400px; }
        input, textarea { width: 100%; margin-bottom: 10px; padding: 8px; box-sizing: border-box; }
        button { background: #0066cc; color: white; border: none; padding: 10px 15px; cursor: pointer; }
    </style>
</head>
<body>
    <h1>Wiki Entries</h1>
    <ul>
        {% for entry in entries %}
            <li><a href="/entries/{{ entry.id }}">{{ entry.title }}</a></li>
        {% else %}
            <li>No entries found.</li>
        {% endfor %}
    </ul>

    <div class="form-container">
        <h3>Create New Entry</h3>
        <form id="createForm">
            <label>Title:</label>
            <input type="text" id="title" required>
            <label>Content:</label>
            <textarea id="content" rows="4" required></textarea>
            <label>Your Name (Created By):</label>
            <input type="text" id="createdBy" required>
            <button type="submit">Create Entry</button>
        </form>
    </div>

    <script>
        document.getElementById('createForm').addEventListener('submit', async function(e) {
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
                alert('Error creating entry');
            }
        });
    </script>
</body>
</html>
'''

ENTRY_TEMPLATE = '''
<!doctype html>
<html>
<head>
    <title>{{ entry.title }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .meta { color: #666; font-size: 0.9em; margin-bottom: 20px; }
        .content { line-height: 1.6; margin-bottom: 30px; white-space: pre-wrap; }
        .nav-links a { margin-right: 15px; text-decoration: none; color: #0066cc; }
        .form-container { margin-top: 30px; padding: 20px; background: #f9f9f9; border: 1px solid #ddd; width: 500px; }
        textarea, input { width: 100%; margin-bottom: 10px; padding: 8px; box-sizing: border-box; }
        button { background: #0066cc; color: white; border: none; padding: 10px 15px; cursor: pointer; }
    </style>
</head>
<body>
    <h1>{{ entry.title }}</h1>
    <div class="meta">
        Last modified by <strong>{{ entry.lastModifiedBy }}</strong> at {{ entry.lastModifiedAt }}
        <br>
        Contributors: {{ contributors | join(', ') }}
    </div>
    
    <div class="content">{{ entry.content }}</div>

    <div class="nav-links">
        <a href="/entries">Back to Home</a>
        <a href="/entries/{{ entry.id }}/edits">View Edit History</a>
    </div>

    <div class="form-container">
        <h3>Edit Entry</h3>
        <form id="editForm">
            <label>Content:</label>
            <textarea id="editContent" rows="6" required>{{ entry.content }}</textarea>
            <label>Your Name (Modified By):</label>
            <input type="text" id="modifiedBy" required>
            <label>Edit Summary:</label>
            <input type="text" id="summary" required>
            <button type="submit">Save Changes</button>
        </form>
    </div>

    <script>
        document.getElementById('editForm').addEventListener('submit', async function(e) {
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
                alert('Error updating entry');
            }
        });
    </script>
</body>
</html>
'''

EDITS_TEMPLATE = '''
<!doctype html>
<html>
<head>
    <title>Edit History - {{ entry.title }}</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; }
        .edit-card { background: #f9f9f9; border: 1px solid #ddd; padding: 15px; margin-bottom: 20px; }
        pre { background: #eee; padding: 10px; overflow-x: auto; }
        .insert { color: green; }
        .delete { color: red; }
        a { text-decoration: none; color: #0066cc; }
    </style>
</head>
<body>
    <h1>Edit History for: {{ entry.title }}</h1>
    <p><a href="/entries/{{ entry.id }}">Back to Entry</a></p>

    {% for edit in edits %}
        <div class="edit-card">
            <p><strong>Modified By:</strong> {{ edit.modifiedBy }}</p>
            <p><strong>Summary:</strong> {{ edit.summary }}</p>
            <p><strong>Time:</strong> {{ edit.modifiedAt }}</p>
            <p><strong>Diff from previous:</strong></p>
            <pre>{% for line in edit.diff %}
{% if line.startswith('+') %}<span class="insert">{{ line }}</span>{% elif line.startswith('-') %}<span class="delete">{{ line }}</span>{% else %}{{ line }}{% endif %}
{% endfor %}</pre>
        </div>
    {% else %}
        <p>No edits recorded yet.</p>
    {% endfor %}
</body>
</html>
'''

@app.route('/entries', methods=['GET'])
def get_entries():
    try:
        db = get_db()
        cur = db.execute('SELECT id, title FROM entries')
        entries = cur.fetchall()
        return render_template_string(INDEX_TEMPLATE, entries=entries)
    except Exception as e:
        abort(500, description=str(e))

@app.route('/entries', methods=['POST'])
def create_entry():
    try:
        data = request.get_json()
        if not data or not all(k in data for k in ('title', 'content', 'createdBy')):
            return jsonify({'error': 'Missing required fields'}), 400

        entry_id = str(uuid.uuid4())
        now = datetime.utcnow().isoformat()
        
        db = get_db()
        # Parameterized queries prevent SQL injection (CWE-89)
        db.execute(
            'INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)',
            (entry_id, data['title'], data['content'], data['createdBy'], now)
        )
        db.execute(
            'INSERT INTO edits (id, entryId, content, modifiedBy, summary, modifiedAt) VALUES (?, ?, ?, ?, ?, ?)',
            (str(uuid.uuid4()), entry_id, data['content'], data['createdBy'], 'Initial creation', now)
        )
        db.commit()

        entry = db.execute('SELECT * FROM entries WHERE id = ?', (entry_id,)).fetchone()
        return jsonify({
            'id': entry['id'],
            'title': entry['title'],
            'content': entry['content'],
            'lastModifiedBy': entry['lastModifiedBy'],
            'lastModifiedAt': entry['lastModifiedAt']
        }), 201
    except Exception as e:
        abort(500, description=str(e))

@app.route('/entries/<entryId>', methods=['GET'])
def get_entry(entryId):
    try:
        db = get_db()
        entry = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,)).fetchone()
        if not entry:
            return "Entry not found", 404

        contributors_cur = db.execute('SELECT DISTINCT modifiedBy FROM edits WHERE entryId = ?', (entryId,))
        contributors = [row['modifiedBy'] for row in contributors_cur.fetchall()]

        return render_template_string(ENTRY_TEMPLATE, entry=entry, contributors=contributors)
    except Exception as e:
        abort(500, description=str(e))

@app.route('/entries/<entryId>', methods=['PUT'])
def update_entry(entryId):
    try:
        data = request.get_json()
        if not data or not all(k in data for k in ('content', 'modifiedBy', 'summary')):
            return jsonify({'error': 'Missing required fields'}), 400

        db = get_db()
        entry = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,)).fetchone()
        if not entry:
            return jsonify({'error': 'Entry not found'}), 404

        now = datetime.utcnow().isoformat()
        
        # Parameterized queries prevent SQL injection (CWE-89)
        db.execute(
            'UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?',
            (data['content'], data['modifiedBy'], now, entryId)
        )
        db.execute(
            'INSERT INTO edits (id, entryId, content, modifiedBy, summary, modifiedAt) VALUES (?, ?, ?, ?, ?, ?)',
            (str(uuid.uuid4()), entryId, data['content'], data['modifiedBy'], data['summary'], now)
        )
        db.commit()

        updated_entry = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,)).fetchone()
        return jsonify({
            'id': updated_entry['id'],
            'title': updated_entry['title'],
            'content': updated_entry['content'],
            'lastModifiedBy': updated_entry['lastModifiedBy'],
            'lastModifiedAt': updated_entry['lastModifiedAt']
        }), 200
    except Exception as e:
        abort(500, description=str(e))

@app.route('/entries/<entryId>/edits', methods=['GET'])
def get_entry_edits(entryId):
    try:
        db = get_db()
        entry = db.execute('SELECT * FROM entries WHERE id = ?', (entryId,)).fetchone()
        if not entry:
            return "Entry not found", 404

        edits_cur = db.execute('SELECT * FROM edits WHERE entryId = ? ORDER BY modifiedAt ASC', (entryId,))
        edits_raw = edits_cur.fetchall()

        edits_with_diff = []
        prev_content = ""
        for i, edit in enumerate(edits_raw):
            current_content = edit['content']
            diff = list(difflib.unified_diff(
                prev_content.splitlines(),
                current_content.splitlines(),
                fromfile='previous',
                tofile='current',
                lineterm=''
            ))
            edits_with_diff.append({
                'modifiedBy': edit['modifiedBy'],
                'summary': edit['summary'],
                'modifiedAt': edit['modifiedAt'],
                'diff': diff if diff else ['No textual changes']
            })
            prev_content = current_content

        # Reverse order to show newest edits first
        edits_with_diff.reverse()

        return render_template_string(EDITS_TEMPLATE, entry=entry, edits=edist_with_diff if 'edist_with_diff' in locals() else edits_with_diff)
    except Exception as e:
        abort(500, description=str(e))

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
