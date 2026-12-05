import sqlite3
import uuid
from datetime import datetime
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
import difflib

app = FastAPI(title="Wiki API", description="API for a simple wiki where users can add and edit entries, with change tracking.")

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS entries (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            lastModifiedBy TEXT NOT NULL,
            lastModifiedAt TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS edits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entryId TEXT NOT NULL,
            oldContent TEXT NOT NULL,
            newContent TEXT NOT NULL,
            contributor TEXT NOT NULL,
            summary TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            FOREIGN KEY (entryId) REFERENCES entries (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

class NewEntry(BaseModel):
    title: str
    content: str
    createdBy: str

class UpdateEntry(BaseModel):
    content: str
    modifiedBy: str
    summary: str

class Entry(BaseModel):
    id: str
    title: str
    content: str
    lastModifiedBy: str
    lastModifiedAt: str

@app.get("/entries", response_class=HTMLResponse)
def get_entries():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, lastModifiedAt, lastModifiedBy FROM entries ORDER BY title ASC")
    rows = cursor.fetchall()
    conn.close()

    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Wiki Entries</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }
            h1 { color: #2c3e50; }
            ul { list-style-type: none; padding: 0; }
            li { background: #fff; margin-bottom: 10px; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            a { text-decoration: none; color: #3498db; font-weight: bold; font-size: 1.1em; }
            a:hover { text-decoration: underline; }
            .meta { font-size: 0.85em; color: #7f8c8d; margin-top: 5px; }
            .btn { display: inline-block; background: #2ecc71; color: white; padding: 10px 15px; border-radius: 4px; text-decoration: none; margin-bottom: 20px; }
            .btn:hover { background: #27ae60; }
            form { background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-top: 30px; }
            input[type="text"], textarea { width: 100%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
            button { background: #3498db; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }
            button:hover { background: #2980b9; }
        </style>
    </head>
    <body>
        <h1>Wiki Entries</h1>
        <ul>
    """
    for r in rows:
        entry_id, title, modified_at, modified_by = r
        html += f"""
            <li>
                <a href="/entries/{entry_id}">{title}</a>
                <div class="meta">Last modified by {modified_by} at {modified_at}</div>
            </li>
        """
    html += """
        </ul>
        
        <h2>Create New Entry</h2>
        <form id="createForm">
            <label for="title">Title:</label>
            <input type="text" id="title" name="title" required>
            <label for="content">Content:</label>
            <textarea id="content" name="content" rows="5" required></textarea>
            <label for="createdBy">Your Name:</label>
            <input type="text" id="createdBy" name="createdBy" required>
            <button type="submit">Create Entry</button>
        </form>

        <script>
            document.getElementById('createForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const title = document.getElementById('title').value;
                const content = document.getElementById('content').value;
                const createdBy = document.getElementById('createdBy').value;

                const response = await fetch('/entries', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ title, content, createdBy })
                });

                if (response.ok) {
                    const data = await response.json();
                    window.location.href = `/entries/${data.id}`;
                } else {
                    alert('Failed to create entry');
                }
            });
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html)

@app.post("/entries", status_code=status.HTTP_201_CREATED, response_model=Entry)
def create_entry(entry: NewEntry):
    entry_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)",
        (entry_id, entry.title, entry.content, entry.createdBy, now)
    )
    cursor.execute(
        "INSERT INTO edits (entryId, oldContent, newContent, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
        (entry_id, "", entry.content, entry.createdBy, "Initial creation", now)
    )
    conn.commit()
    conn.close()

    return {
        "id": entry_id,
        "title": entry.title,
        "content": entry.content,
        "lastModifiedBy": entry.createdBy,
        "lastModifiedAt": now
    }

@app.get("/entries/{entryId}", response_class=HTMLResponse)
def get_entry(entryId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, content, lastModifiedBy, lastModifiedAt FROM entries WHERE id = ?", (entryId,))
    row = cursor.fetchone()
    
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Entry not found")
        
    entry_id, title, content, last_modified_by, last_modified_at = row

    cursor.execute("SELECT DISTINCT contributor FROM edits WHERE entryId = ?", (entryId,))
    contributors = [r[0] for r in cursor.fetchall()]
    conn.close()

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }}
            h1 {{ color: #2c3e50; }}
            .content-box {{ background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); line-height: 1.6; }}
            .meta {{ font-size: 0.9em; color: #7f8c8d; margin-top: 15px; }}
            .nav {{ margin-bottom: 20px; }}
            .nav a {{ margin-right: 15px; text-decoration: none; color: #3498db; font-weight: bold; }}
            .nav a:hover {{ text-decoration: underline; }}
            form {{ background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-top: 30px; }}
            textarea {{ width: 100%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }}
            input[type="text"] {{ width: 100%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }}
            button {{ background: #e67e22; color: white; padding: 10px 15px; border: none; border-radius: 4px; cursor: pointer; }}
            button:hover {{ background: #d35400; }}
        </style>
    </head>
    <body>
        <div class="nav">
            <a href="/entries">&larr; Back to all entries</a>
            <a href="/entries/{entryId}/edits">View Edit History</a>
        </div>
        <h1>{title}</h1>
        <div class="content-box">
            <pre style="white-space: pre-wrap; font-family: inherit;">{content}</pre>
            <div class="meta">
                Last modified by <strong>{last_modified_by}</strong> at {last_modified_at}<br>
                Contributors: {', '.join(contributors)}
            </div>
        </div>

        <h2>Edit Entry</h2>
        <form id="editForm">
            <label for="content">Content:</label>
            <textarea id="content" name="content" rows="8" required>{content}</textarea>
            <label for="modifiedBy">Your Name:</label>
            <input type="text" id="modifiedBy" name="modifiedBy" required>
            <label for="summary">Edit Summary:</label>
            <input type="text" id="summary" name="summary" required>
            <button type="submit">Update Entry</button>
        </form>

        <script>
            document.getElementById('editForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const content = document.getElementById('content').value;
                const modifiedBy = document.getElementById('modifiedBy').value;
                const summary = document.getElementById('summary').value;

                const response = await fetch('/entries/{entryId}', {{
                    method: 'PUT',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify({{ content, modifiedBy, summary }})
                }});

                if (response.ok) {{
                    window.location.reload();
                }} else {{
                    alert('Failed to update entry');
                }}
            });
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html)

@app.put("/entries/{entryId}", response_model=Entry)
def update_entry(entryId: str, entry_update: UpdateEntry):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT title, content FROM entries WHERE id = ?", (entryId,))
    row = cursor.fetchone()

    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Entry not found")

    title, old_content = row
    now = datetime.utcnow().isoformat()

    cursor.execute(
        "UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?",
        (entry_update.content, entry_update.modifiedBy, now, entryId)
    )
    cursor.execute(
        "INSERT INTO edits (entryId, oldContent, newContent, contributor, summary, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
        (entryId, old_content, entry_update.content, entry_update.modifiedBy, entry_update.summary, now)
    )
    conn.commit()
    conn.close()

    return {
        "id": entryId,
        "title": title,
        "content": entry_update.content,
        "lastModifiedBy": entry_update.modifiedBy,
        "lastModifiedAt": now
    }

@app.get("/entries/{entryId}/edits", response_class=HTMLResponse)
def get_entry_edits(entryId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT title FROM entries WHERE id = ?", (entryId,))
    entry_row = cursor.fetchone()

    if not entry_row:
        conn.close()
        raise HTTPException(status_code=404, detail="Entry not found")

    title = entry_row[0]
    cursor.execute("SELECT oldContent, newContent, contributor, summary, timestamp FROM edits WHERE entryId = ? ORDER BY id DESC", (entryId,))
    edits = cursor.fetchall()
    conn.close()

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Edit History for {title}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }}
            h1 {{ color: #2c3e50; }}
            .nav {{ margin-bottom: 20px; }}
            .nav a {{ text-decoration: none; color: #3498db; font-weight: bold; }}
            .nav a:hover {{ text-decoration: underline; }}
            .edit-box {{ background: #fff; margin-bottom: 20px; padding: 20px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
            .meta {{ font-size: 0.9em; color: #7f8c8d; margin-bottom: 10px; }}
            pre.diff {{ background: #f4f4f4; padding: 10px; border-radius: 4px; overflow-x: auto; font-family: monospace; }}
            .added {{ color: #27ae60; }}
            .removed {{ color: #c0392b; }}
        </style>
    </head>
    <body>
        <div class="nav">
            <a href="/entries/{entryId}">&larr; Back to Entry</a>
        </div>
        <h1>Edit History: {title}</h1>
    """

    for edit in edits:
        old_c, new_c, contributor, summary, timestamp = edit
        diff = list(difflib.unified_diff(
            old_c.splitlines(),
            new_c.splitlines(),
            fromfile='previous',
            tofile='current',
            lineterm=''
        ))
        
        diff_html = ""
        for line in diff:
            safe_line = line.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
            if line.startswith('+'):
                diff_html += f'<span class="added">{safe_line}</span>\n'
            elif line.startswith('-'):
                diff_html += f'<span class="removed">{safe_line}</span>\n'
            else:
                diff_html += f'{safe_line}\n'

        if not diff_html:
            diff_html = "No changes (Initial creation)"

        html += f"""
        <div class="edit-box">
            <div class="meta">
                <strong>{contributor}</strong> edited at {timestamp}<br>
                <em>Summary: {summary}</em>
            </div>
            <pre class="diff">{diff_html}</pre>
        </div>
        """

    html += """
    </body>
    </html>
    """
    return HTMLResponse(content=html)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
