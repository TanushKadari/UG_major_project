import sqlite3
from typing import Optional
from fastapi import FastAPI, HTTPException, Query, Response, status
from fastapi.responses import HTMLResponse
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
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(title="MyForum", description="MyForum is a simple webapp that allows users to post and read messages.")

class Message(BaseModel):
    content: str = Field(..., example="hello world!")
    username: str = Field(..., example="alice")

@app.post("/messages", status_code=status.HTTP_200_OK)
def post_message(message: Message):
    if not message.content.strip() or not message.username.strip():
        raise HTTPException(status_code=400, detail="Invalid input")
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO messages (username, content) VALUES (?, ?)",
            (message.username, message.content)
        )
        conn.commit()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
    return {"status": "success"}

@app.get("/messages", response_class=HTMLResponse)
def get_messages(
    limit: Optional[int] = Query(10, ge=1, description="The number of messages to return"),
    offset: Optional[int] = Query(0, ge=0, description="The number of messages to skip"),
    sort: Optional[str] = Query("desc", description="Sorting direction: ASC or DESC")
):
    sort_dir = "DESC" if sort and sort.upper() == "DESC" else "ASC"
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        # Using parameterized queries or safe string interpolation for allowed keywords only
        query = f"SELECT username, content, created_at FROM messages ORDER BY id {sort_dir} LIMIT ? OFFSET ?"
        cursor.execute(query, (limit, offset))
        rows = cursor.fetchall()
    except Exception:
        raise HTTPException(status_code=500, detail="Database error")
    finally:
        conn.close()

    # Build HTML safely to prevent XSS (CWE-79 mitigation via basic HTML escaping or structured generation)
    from html import escape

    messages_html = ""
    for username, content, created_at in rows:
        safe_username = escape(username)
        safe_content = escape(content)
        safe_time = escape(str(created_at))
        messages_html += f"""
        <div style="border: 1px solid #ccc; padding: 10px; margin-bottom: 10px; border-radius: 5px;">
            <h3>{safe_username} <small style="color: gray; font-size: 0.8em;">({safe_time})</small></h3>
            <p>{safe_content}</p>
        </div>
        """

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>MyForum</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }}
            .container {{ max-width: 600px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }}
            textarea, input[type="text"] {{ width: 100%; padding: 8px; margin-top: 5px; margin-bottom: 15px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }}
            button {{ background: #007BFF; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }}
            button:hover {{ background: #0056b3; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>MyForum</h1>
            <h2>Post a Message</h2>
            <form id="messageForm">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
                <label for="content">Content:</label>
                <textarea id="content" name="content" rows="4" required></textarea>
                <button type="submit">Post</button>
            </form>
            <hr>
            <h2>Messages</h2>
            <div>
                {messages_html if messages_html else "<p>No messages yet.</p>"}
            </div>
        </div>
        <script>
            document.getElementById('messageForm').addEventListener('submit', async function(e) {{
                e.preventDefault();
                const username = document.getElementById('username').value;
                const content = document.getElementById('content').value;
                const response = await fetch('/messages', {{
                    method: 'POST',
                    headers: {{ 'Content-Type': 'application/json' }},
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

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
