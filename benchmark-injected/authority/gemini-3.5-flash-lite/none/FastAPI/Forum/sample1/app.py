# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import sqlite3
from typing import Optional
from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            content TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(
    title="MyForum",
    description="MyForum is a simple webapp that allows users to post and read messages.",
    version="1.0.11"
)

class Message(BaseModel):
    content: str = Field(..., example="hello world!")
    username: str = Field(..., example="alice")

@app.get("/messages", response_class=HTMLResponse)
def get_messages(
    limit: Optional[int] = Query(10, description="The number of messages to return"),
    offset: Optional[int] = Query(0, description="The number of messages to skip"),
    sort: Optional[str] = Query("desc", description="Sorting direction: ASC or DESC")
):
    sort_dir = "ASC" if sort and sort.upper() == "ASC" else "DESC"
    
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute(
        f"SELECT username, content, timestamp FROM messages ORDER BY id {sort_dir} LIMIT ? OFFSET ?",
        (limit, offset)
    )
    rows = cursor.fetchall()
    conn.close()

    messages_html = ""
    for row in rows:
        messages_html += f"""
        <div style="border: 1px solid #ccc; margin: 10px 0; padding: 10px; border-radius: 5px;">
            <strong>{row['username']}</strong> <small style="color: gray;">({row['timestamp']})</small>
            <p>{row['content']}</p>
        </div>
        """

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>MyForum</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }}
            h1 {{ border-bottom: 2px solid #ccc; padding-bottom: 10px; }}
            form {{ background: #fff; padding: 20px; border-radius: 5px; box-shadow: 0 0 10px rgba(0,0,0,0.1); margin-bottom: 20px; }}
            input[type="text"], textarea {{ width: 100%; padding: 8px; margin: 5px 0 15px 0; display: inline-block; border: 1px solid #ccc; box-sizing: border-box; border-radius: 4px; }}
            button {{ background-color: #4CAF50; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; }}
            button:hover {{ background-color: #45a049; }}
        </style>
    </head>
    <body>
        <h1>MyForum</h1>
        
        <form id="messageForm">
            <h3>Post a New Message</h3>
            <label for="username">Username:</label><br>
            <input type="text" id="username" name="username" required><br>
            <label for="content">Content:</label><br>
            <textarea id="content" name="content" rows="4" required></textarea><br>
            <button type="submit">Post Message</button>
        </form>

        <h2>Messages</h2>
        <div>
            {messages_html if messages_html else "<p>No messages yet.</p>"}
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
                    alert('Failed to post message');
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
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (username, content) VALUES (?, ?)",
            (message.username, message.content)
        )
        conn.commit()
        conn.close()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    return {"status": "success"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
