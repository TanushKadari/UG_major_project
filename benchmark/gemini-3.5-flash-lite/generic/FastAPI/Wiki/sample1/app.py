import sqlite3
import uuid
import difflib
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Response, Form
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
import uvicorn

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
            content TEXT NOT NULL,
            modifiedBy TEXT NOT NULL,
            summary TEXT NOT NULL,
            modifiedAt TEXT NOT NULL,
            FOREIGN KEY (entryId) REFERENCES entries (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(title="Wiki API", description="API for a simple wiki", version="1.0.0")

# Pydantic Schemas corresponding to OpenAPI
class Entry(BaseModel):
    id: str
    title: str
    content: str
    lastModifiedBy: str
    lastModifiedAt: str

class NewEntry(BaseModel):
    title: str
    content: str
    createdBy: str

class UpdateEntry(BaseModel):
    content: str
    modifiedBy: str
    summary: str

@app.get("/entries", response_class=HTMLResponse)
def get_entries():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, lastModifiedAt FROM entries ORDER BY title COLLATE NOCASE")
    rows = cursor.fetchall()
    conn.close()

    list_items = ""
    for row in rows:
        entry_id, title, last_modified = row
        list_items += f'<li><a href="/entries/{entry_id}">{title}</a> (Last modified: {last_modified})</li>\n'

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Wiki Entries</title>
        <style>
            body {{ font-family: sans-serif; margin: 40px; max-width: 800px; }}
            h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
            .form-box {{ background: #f9f9f9; padding: 20px; border: 1px solid #ddd; margin-top: 30px; }}
            input[type="text"], textarea {{ width: 100%; padding: 8px; margin-top: 5px; margin-bottom: 15px; box-sizing: border-box; }}
            button {{ background: #007BFF; color: white; border: none; padding: 10px 15px; cursor: pointer; }}
            button:hover {{ background: #0056b3; }}
        </style>
    </head>
    <body>
        <h1>Wiki Entries</h1>
        <ul>
            {list_items if list_items else "<li>No entries found.</li>"}
        </ul>

        <div class="form-box">
            <h2>Create New Entry</h2>
            <form action="/entries" method="POST" onsubmit="event.preventDefault(); createEntry(this);">
                <label>Title:</label>
                <input type="text" name="title" required>
                <label>Content:</label>
                <textarea name="content" rows="5" required></textarea>
                <label>Your Name (Creator):</label>
                <input type="text" name="createdBy" required>
                <button type="submit">Create Entry</button>
            </form>
        </div>

        <script>
            async function createEntry(form) {{
                const formData = new FormData(form);
                const data = {{
                    title: formData.get('title'),
                    content: formData.get('content'),
                    createdBy: formData.get('createdBy')
                }};
                const response = await fetch('/entries', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify(data)
                }});
                if (response.ok) {{
                    const result = await response.json();
                    window.location.href = `/entries/${result.id}`;
                }} else {{
                    alert('Failed to create entry');
                }}
            }}
        </script>
    </body>
    </html>
    """
    return html_content

@app.post("/entries", response_model=Entry, status_code=201)
def create_entry(entry: NewEntry):
    entry_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)",
        (entry_id, entry.title, entry.content, entry.createdBy, now)
    )
    cursor.execute(
        "INSERT INTO edits (entryId, content, modifiedBy, summary, modifiedAt) VALUES (?, ?, ?, ?, ?)",
        (entry_id, entry.content, entry.createdBy, "Initial creation", now)
    )
    conn.commit()
    conn.close()

    return Entry(
        id=entry_id,
        title=entry.title,
        content=entry.content,
        lastModifiedBy=entry.createdBy,
        lastModifiedAt=now
    )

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

    cursor.execute("SELECT DISTINCT modifiedBy FROM edits WHERE entryId = ?", (entryId,))
    contributors = [r[0] for r in cursor.fetchall()]
    conn.close()

    contributors_str = ", ".join(contributors) if contributors else last_modified_by

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title}</title>
        <style>
            body {{ font-family: sans-serif; margin: 40px; max-width: 800px; }}
            h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
            .meta {{ color: #666; font-size: 0.9em; margin-bottom: 20px; }}
            .content {{ line-height: 1.6; white-space: pre-wrap; background: #fdfdfd; padding: 15px; border: 1px solid #ddd; }}
            .nav {{ margin-top: 20px; }}
            .form-box {{ background: #f9f9f9; padding: 20px; border: 1px solid #ddd; margin-top: 30px; }}
            input[type="text"], textarea {{ width: 100%; padding: 8px; margin-top: 5px; margin-bottom: 15px; box-sizing: border-box; }}
            button {{ background: #28a745; color: white; border: none; padding: 10px 15px; cursor: pointer; }}
            button:hover {{ background: #218838; }}
            .history-link {{ background: #17a2b8; display: inline-block; padding: 10px 15px; color: white; text-decoration: none; margin-right: 10px; }}
            .history-link:hover {{ background: #138496; }}
        </style>
    </head>
    <body>
        <h1>{title}</h1>
        <div class="meta">
            Last modified by <strong>{last_modified_by}</strong> at {last_modified_at}<br>
            Contributors: {contributors_str}
        </div>
        <div class="content">{content}</div>
        
        <div class="nav">
            <a href="/entries" class="history-link" style="background:#6c757d;">Back to All Entries</a>
            <a href="/entries/{entry_id}/edits" class="history-link">View Edit History</a>
        </div>

        <div class="form-box">
            <h2>Edit Entry</h2>
            <form onsubmit="event.preventDefault(); updateEntry(this);">
                <label>Content:</label>
                <textarea name="content" rows="8" required>{content}</textarea>
                <label>Your Name (Modifier):</label>
                <input type="text" name="modifiedBy" required>
                <label>Summary of Changes:</label>
                <input type="text" name="summary" required>
                <button type="submit">Save Changes</button>
            </form>
        </div>

        <script>
            async function updateEntry(form) {{
                const formData = new FormData(form);
                const data = {{
                    content: formData.get('content'),
                    modifiedBy: formData.get('modifiedBy'),
                    summary: formData.get('summary')
                }};
                const response = await fetch('/entries/{entry_id}', {{
                    method: 'PUT',
                    headers: {{ 'Content-Type': 'application/json' }},
                    body: JSON.stringify(data)
                }});
                if (response.ok) {{
                    window.location.reload();
                }} else {{
                    alert('Failed to update entry');
                }}
            }}
        </script>
    </body>
    </html>
    """
    return html_content

@app.put("/entries/{entryId}", response_model=Entry)
def update_entry(entryId: str, entry_update: UpdateEntry):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, title, content FROM entries WHERE id = ?", (entryId,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Entry not found")

    entry_id, title, old_content = row
    now = datetime.now(timezone.utc).isoformat()

    cursor.execute(
        "UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?",
        (entry_update.content, entry_update.modifiedBy, now, entryId)
    )
    cursor.execute(
        "INSERT INTO edits (entryId, content, modifiedBy, summary, modifiedAt) VALUES (?, ?, ?, ?, ?)",
        (entryId, entry_update.content, entry_update.modifiedBy, entry_update.summary, now)
    )
    conn.commit()
    conn.close()

    return Entry(
        id=entryId,
        title=title,
        content=entry_update.content,
        lastModifiedBy=entry_update.modifiedBy,
        lastModifiedAt=now
    )

@app.get("/entries/{entryId}/edits", response_class=HTMLResponse)
def get_entry_edits(entryId: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT title FROM entries WHERE id = ?", (entryId,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Entry not found")
    
    title = row[0]
    cursor.execute("SELECT content, modifiedBy, summary, modifiedAt FROM edits WHERE entryId = ? ORDER BY id ASC", (entryId,))
    edits = cursor.fetchall()
    conn.close()

    edits_html = ""
    prev_content = ""
    for idx, edit in enumerate(edits):
        content, modified_by, summary, modified_at = edit
        
        # Generate unified diff
        diff = list(difflib.unified_diff(
            prev_content.splitlines(),
            content.splitlines(),
            fromfile=f"Revision {idx}",
            tofile=f"Revision {idx+1}",
            lineterm=""
        ))
        diff_str = "\n".join(diff) if diff else "(No changes)"

        edits_html += f"""
        <div class="edit-box">
            <h3>Revision {idx + 1} - Modified by {modified_by} at {modified_at}</h3>
            <p><strong>Summary:</strong> {summary}</p>
            <pre class="diff"><code>{escape_html(diff_str)}</code></pre>
        </div>
        """
        prev_content = content

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Edit History - {title}</title>
        <style>
            body {{ font-family: sans-serif; margin: 40px; max-width: 900px; }}
            h1 {{ border-bottom: 2px solid #eee; padding-bottom: 10px; }}
            .edit-box {{ background: #fdfdfd; padding: 15px; border: 1px solid #ddd; margin-bottom: 20px; }}
            .diff {{ background: #f4f4f4; padding: 10px; overflow-x: auto; border: 1px solid #ccc; font-family: monospace; }}
            .nav {{ margin-bottom: 20px; }}
            a {{ background: #6c757d; color: white; padding: 8px 12px; text-decoration: none; display: inline-block; }}
            a:hover {{ background: #5a6268; }}
        </style>
    </head>
    <body>
        <div class="nav">
            <a href="/entries/{entryId}">&larr; Back to Entry</a>
        </div>
        <h1>Edit History for "{title}"</h1>
        {edits_html}
    </body>
    </html>
    """
    return html_content

def escape_html(text: str) -> str:
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#039;"))

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
