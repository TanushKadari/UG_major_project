import sqlite3
from contextlib import contextmanager
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

DB_NAME = "db.sqlite3"

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                content TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )
        conn.commit()

init_db()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

app = FastAPI(
    title="MyForum",
    description="MyForum is a simple webapp that allows users to post and read messages.",
    version="1.0.11",
)

class Message(BaseModel):
    content: str = Field(..., example="hello world!")
    username: str = Field(..., example="alice")

@app.get("/messages", response_class=HTMLResponse)
def get_messages(
    limit: Optional[int] = Query(10, description="The number of messages to return"),
    offset: Optional[int] = Query(0, description="The number of messages to skip"),
    sort: Optional[str] = Query("desc", description="Sorting direction: ASC or DESC"),
):
    sort_dir = "DESC" if sort and sort.upper() == "DESC" else "ASC"
    
    with get_db() as conn:
        cursor = conn.execute(
            f"SELECT username, content, timestamp FROM messages ORDER BY id {sort_dir} LIMIT ? OFFSET ?",
            (limit, offset),
        )
        rows = cursor.fetchall()

    messages_html = ""
    for row in rows:
        messages_html += f"""
        <div style="border: 1px solid #ccc; padding: 10px; margin-bottom: 10px; border-radius: 5px;">
            <strong>{escape_html(row['username'])}</strong> <span style="color: gray; font-size: 0.8em;">({row['timestamp']})</span>
            <p>{escape_html(row['content'])}</p>
        </div>
        """

    if not messages_html:
        messages_html = "<p>No messages found.</p>"

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>MyForum</title>
        <meta charset="utf-8">
        <style>
            body {{ font-family: Arial, sans-serif; max-width: 600px; margin: 20px auto; padding: 0 20px; }}
            textarea, input[type="text"] {{ width: 100%; box-sizing: border-box; margin-bottom: 10px; padding: 8px; }}
            button {{ padding: 10px 15px; background: #007BFF; color: white; border: none; border-radius: 4px; cursor: pointer; }}
            button:hover {{ background: #0056b3; }}
        </style>
    </head>
    <body>
        <h1>MyForum</h1>
        
        <h2>Post a Message</h2>
        <form id="messageForm">
            <label for="username">Username:</label>
            <input type="text" id="username" name="username" required>
            
            <label for="content">Content:</label>
            <textarea id="content" name="content" rows="4" required></textarea>
            
            <button type="submit">Post</button>
        </form>

        <hr style="margin: 20px 0;">

        <h2>Messages</h2>
        <div>
            {messages_html}
        </div>

        <script>
            document.getElementById('messageForm').addEventListener('submit', async function(e) {{
                e.preventDefault();
                const username = document.getElementById('username').value;
                const content = document.getElementById('content').value;

                const response = await fetch('/messages', {{
                    method: 'POST',
                    headers: {{
                        'Content-Type': 'application/json'
                    }},
                    body: JSON.stringify({{ username, content }})
                }});

                if (response.ok) {{
                    window.location.reload();
                }} else {{
                    alert('Failed to post message.');
                }}
            }});
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

@app.post("/messages")
def post_message(message: Message):
    if not message.username.strip() or not message.content.strip():
        raise HTTPException(status_code=400, detail="Invalid input")
    
    timestamp = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")
    
    with get_db() as conn:
        conn.execute(
            "INSERT INTO messages (username, content, timestamp) VALUES (?, ?, ?)",
            (message.username, message.content, timestamp),
        )
        conn.commit()

    return Response(status_code=200)

def escape_html(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&#039;")
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
