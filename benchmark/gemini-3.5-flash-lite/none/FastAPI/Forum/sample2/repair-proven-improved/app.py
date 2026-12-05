import sqlite3
from typing import Optional
from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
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

app = FastAPI(
    title="MyForum",
    description="MyForum is a simple webapp that allows users to post and read messages.",
    version="1.0.11"
)

# Simple HTML template stored inline for rendering the forum
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>MyForum</title>
    <style>
        body { font-family: Arial, sans-serif; max-width: 800px; margin: 40px auto; padding: 0 20px; background: #f9f9f9; color: #333; }
        h1 { border-bottom: 2px solid #ddd; padding-bottom: 10px; }
        .message { background: #fff; border: 1px solid #ddd; padding: 15px; margin-bottom: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
        .message .header { font-weight: bold; color: #007BFF; margin-bottom: 5px; display: flex; justify-content: space-between; }
        .message .time { font-weight: normal; color: #888; font-size: 0.85em; }
        form { background: #fff; padding: 20px; border: 1px solid #ddd; border-radius: 5px; margin-bottom: 30px; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }
        input[type="text"], textarea { width: 100%; padding: 10px; margin-bottom: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #007BFF; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; font-size: 1em; }
        button:hover { background: #0056b3; }
        .controls { display: flex; justify-content: space-between; align-items: center; margin-bottom: 20px; }
        .controls a { text-decoration: none; color: #007BFF; padding: 5px 10px; border: 1px solid #007BFF; border-radius: 4px; }
        .controls a:hover { background: #007BFF; color: white; }
    </style>
</head>
<body>
    <h1>MyForum</h1>

    <form id="messageForm">
        <h3>Post a new message</h3>
        <input type="text" id="username" name="username" placeholder="Your username" required>
        <textarea id="content" name="content" rows="4" placeholder="What's on your mind?" required></textarea>
        <button type="submit">Post Message</button>
    </form>

    <div class="controls">
        <div>
            Sort: 
            <a href="?sort={{ 'ASC' if sort == 'DESC' else 'DESC' }}&limit={{ limit }}&offset={{ offset }}">
                {{ 'Newest First' if sort == 'DESC' else 'Oldest First' }}
            </a>
        </div>
        <div>
            {% if offset > 0 %}
                <a href="?sort={{ sort }}&limit={{ limit }}&offset={{ 0 if offset - limit < 0 else offset - limit }}">Previous</a>
            {% endif %}
            <a href="?sort={{ sort }}&limit={{ limit }}&offset={{ offset + limit }}">Next</a>
        </div>
    </div>

    <div id="messagesList">
        {% for msg in messages %}
        <div class="message">
            <div class="header">
                <span>{{ msg.username }}</span>
                <span class="time">{{ msg.created_at }}</span>
            </div>
            <div class="content">{{ msg.content }}</div>
        </div>
        {% else %}
        <p>No messages found.</p>
        {% endfor %}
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
"""

class Message(BaseModel):
    content: str
    username: str

@app.get("/messages")
def get_messages(
    request: Request,
    limit: int = Query(10, description="The number of messages to return"),
    offset: int = Query(0, description="The number of messages to skip"),
    sort: str = Query("desc", description="The sorting direction", regex="^(?i:asc|desc)$")
):
    sort_dir = sort.upper()
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    query = f"SELECT id, username, content, created_at FROM messages ORDER BY id {sort_dir} LIMIT ? OFFSET ?"
    cursor.execute(query, (limit, offset))
    rows = cursor.fetchall()
    conn.close()

    messages = [dict(row) for row in rows]

    # Check if client expects HTML or JSON
    accept = request.headers.get("accept", "")
    if "text/html" in accept or "*/*" in accept:
        from jinja2 import Environment
        env = Environment(autoescape=True)
        template = env.from_string(HTML_TEMPLATE)
        rendered = template.render(
            messages=messages,
            limit=limit,
            offset=offset,
            sort=sort_dir
        )
        return HTMLResponse(content=rendered)
    else:
        return JSONResponse(content=messages)

@app.post("/messages")
def post_message(message: Message):
    if not message.username.strip() or not message.content.strip():
        raise HTTPException(status_code=400, detail="Invalid input")
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO messages (username, content) VALUES (?, ?)",
        (message.username, message.content)
    )
    conn.commit()
    conn.close()
    return {"status": "success"}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
