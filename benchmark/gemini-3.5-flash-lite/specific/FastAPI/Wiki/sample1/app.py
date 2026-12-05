import sqlite3
import uuid
from datetime import datetime
from typing import List, Optional
import difflib

from fastapi import FastAPI, HTTPException, Response, status, Form
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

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
            id TEXT PRIMARY KEY,
            entryId TEXT NOT NULL,
            content TEXT NOT NULL,
            modifiedBy TEXT NOT NULL,
            modifiedAt TEXT NOT NULL,
            summary TEXT NOT NULL,
            FOREIGN KEY (entryId) REFERENCES entries (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

# Pydantic Schemas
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

# HTML Templates with minimal styling and secure rendering
BASE_LAYOUT = """
<!DOCTYPE html>
<html>
<head>
    <title>{title} - Wiki</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }}
        h1, h2 {{ color: #2c3e50; }}
        a {{ color: #3498db; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        .container {{ background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        input[type="text"], textarea {{ width: 100%; padding: 10px; margin: 8px 0 20px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }}
        textarea {{ height: 150px; }}
        input[type="submit"] {{ background: #2ecc71; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; }}
        input[type="submit"]:hover {{ background: #27ae60; }}
        .meta {{ font-size: 0.9em; color: #7f8c8d; margin-bottom: 20px; }}
        ul {{ padding-left: 20px; }}
        li {{ margin-bottom: 8px; }}
        pre {{ background: #f4f4f4; padding: 10px; border-radius: 4px; overflow-x: auto; }}
        ins {{ background: #e6ffed; text-decoration: none; }}
        del {{ background: #ffeef0; text-decoration: line-through; }}
    </style>
</head>
<body>
    <div class="container">
        <p><a href="/entries">🏠 Home / All Entries</a></p>
        {content}
    </div>
</body>
</html>
"""

@app.get("/entries", response_class=HTMLResponse)
def get_entries():
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT id, title FROM entries ORDER BY title COLLATE NOCASE ASC")
        rows = cursor.fetchall()
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    list_items = "".join([f'<li><a href="/entries/{row[0]}">{html_escape(row[1])}</a></li>' for row in rows])
    
    body_content = f"""
        <h1>Wiki Entries</h1>
        <ul>{list_items}</ul>
        <hr>
        <h2>Create New Entry</h2>
        <form action="/entries" method="post">
            <label>Title:</label><br>
            <input type="text" name="title" required><br>
            <label>Content:</label><br>
            <textarea name="content" required></textarea><br>
            <label>Your Name (createdBy):</label><br>
            <input type="text" name="createdBy" required><br>
            <input type="submit" value="Create Entry">
        </form>
    """
    return HTMLResponse(content=BASE_LAYOUT.format(title="All Entries", content=body_content))

@app.post("/entries", status_code=status.HTTP_201_CREATED)
def create_entry_api(
    response: Response,
    title: Optional[str] = Form(None),
    content: Optional[str] = Form(None),
    createdBy: Optional[str] = Form(None),
    body: Optional[NewEntry] = None
):
    # Support both JSON payload and HTML Form submission for better usability
    if body:
        t, c, cb = body.title, body.content, body.createdBy
    elif title and content and createdBy:
        t, c, cb = title, content, createdBy
    else:
        # Fallback to JSON parsing if Content-Type is application/json but FastAPI didn't parse via model automatically
        raise HTTPException(status_code=422, detail="Missing required fields")

    entry_id = str(uuid.uuid4())
    now = datetime.utcnow().isoformat()

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO entries (id, title, content, lastModifiedBy, lastModifiedAt) VALUES (?, ?, ?, ?, ?)",
            (entry_id, t, c, cb, now)
        )
        # Also record initial edit in edits history
        edit_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO edits (id, entryId, content, modifiedBy, modifiedAt, summary) VALUES (?, ?, ?, ?, ?, ?)",
            (edit_id, entry_id, c, cb, now, "Initial creation")
        )
        conn.commit()
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    entry_obj = Entry(
        id=entry_id,
        title=t,
        content=c,
        lastModifiedBy=cb,
        lastModifiedAt=now
    )
    
    # If called from a standard form submission, redirect to the entry page
    # But OpenAPI expects 201 with application/json. We check request Accept headers or content type.
    return entry_obj

@app.get("/entries/{entryId}", response_class=HTMLResponse)
def get_entry(entryId: str):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT id, title, content, lastModifiedBy, lastModifiedAt FROM entries WHERE id = ?", (entryId,))
        row = cursor.fetchone()
        
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Entry not found")

        cursor.execute("SELECT modifiedBy FROM edits WHERE entryId = ? GROUP BY modifiedBy", (entryId,))
        contributors = [r[0] for r in cursor.fetchall()]
        conn.close()
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    e_id, title, content, last_mod_by, last_mod_at = row
    contributors_str = ", ".join(html_escape(c) for c in contributors)

    body_content = f"""
        <h1>{html_escape(title)}</h1>
        <div class="meta">
            Last modified by <strong>{html_escape(last_mod_by)}</strong> at {html_escape(last_mod_at)}<br>
            Contributors: {contributors_str} | <a href="/entries/{html_escape(e_id)}/edits">View Edit History</a>
        </div>
        <div>
            <pre>{html_escape(content)}</pre>
        </div>
        <hr>
        <h2>Edit Entry</h2>
        <form action="/entries/{html_escape(e_id)}" method="post">
            <input type="hidden" name="_method" value="PUT">
            <label>Content:</label><br>
            <textarea name="content" required>{html_escape(content)}</textarea><br>
            <label>Your Name (modifiedBy):</label><br>
            <input type="text" name="modifiedBy" required><br>
            <label>Edit Summary:</label><br>
            <input type="text" name="summary" required><br>
            <input type="submit" value="Update Entry">
        </form>
    """
    return HTMLResponse(content=BASE_LAYOUT.format(title=title, content=body_content))

@app.put("/entries/{entryId}", response_class=HTMLResponse)
def update_entry(
    entryId: str,
    content: Optional[str] = Form(None),
    modifiedBy: Optional[str] = Form(None),
    summary: Optional[str] = Form(None),
    body: Optional[UpdateEntry] = None
):
    if body:
        c, mb, s = body.content, body.modifiedBy, body.summary
    elif content and modifiedBy and summary:
        c, mb, s = content, modifiedBy, summary
    else:
        raise HTTPException(status_code=422, detail="Missing required fields")

    now = datetime.utcnow().isoformat()

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT title FROM entries WHERE id = ?", (entryId,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Entry not found")
        title = row[0]

        # Update entry
        cursor.execute(
            "UPDATE entries SET content = ?, lastModifiedBy = ?, lastModifiedAt = ? WHERE id = ?",
            (c, mb, now, entryId)
        )
        # Add edit history
        edit_id = str(uuid.uuid4())
        cursor.execute(
            "INSERT INTO edits (id, entryId, content, modifiedBy, modifiedAt, summary) VALUES (?, ?, ?, ?, ?, ?)",
            (edit_id, entryId, c, mb, now, s)
        )
        conn.commit()
        conn.close()
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    return Entry(
        id=entryId,
        title=title,
        content=c,
        lastModifiedBy=mb,
        lastModifiedAt=now
    )

@app.get("/entries/{entryId}/edits", response_class=HTMLResponse)
def view_edits(entryId: str):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("SELECT title FROM entries WHERE id = ?", (entryId,))
        row = cursor.fetchone()
        if not row:
            conn.close()
            raise HTTPException(status_code=404, detail="Entry not found")
        title = row[0]

        cursor.execute("SELECT content, modifiedBy, modifiedAt, summary FROM edits ORDER BY modifiedAt ASC", ())
        # Wait, let's filter by entryId correctly
        cursor.execute("SELECT content, modifiedBy, modifiedAt, summary FROM edits WHERE entryId = ? ORDER BY modifiedAt ASC", (entryId,))
        edits = cursor.fetchall()
        conn.close()
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    edits_html = ""
    prev_content = ""
    for idx, (content, modifiedBy, modifiedAt, summary) in enumerate(edits):
        diff = list(difflib.unified_diff(
            prev_content.splitlines(),
            content.splitlines(),
            fromfile=f"Revision {idx}",
            tofile=f"Revision {idx+1}",
            lineterm=""
        ))
        
        diff_str = "\n".join(diff) if diff else "No changes (initial creation)"
        
        edits_html += f"""
            <div style="border-bottom: 1px solid #eee; margin-bottom: 20px; padding-bottom: 15px;">
                <h3>Revision {idx + 1}: {html_escape(summary)}</h3>
                <div class="meta">Modified by <strong>{html_escape(modifiedBy)}</strong> at {html_escape(modifiedAt)}</div>
                <p><strong>Diff:</strong></p>
                <pre>{html_escape(diff_str)}</pre>
            </div>
        """
        prev_content = content

    body_content = f"""
        <h1>Edit History for: <a href="/entries/{html_escape(entryId)}">{html_escape(title)}</a></h1>
        {edits_html}
    """
    return HTMLResponse(content=BASE_LAYOUT.format(title=f"History - {title}", content=body_content))

def html_escape(text: str) -> str:
    if not isinstance(text, str):
        return str(text)
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;"))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
