import os
import sqlite3
import html
from fastapi import FastAPI, Form, File, UploadFile, HTTPException, Response, status
from fastapi.responses import HTMLResponse

app = FastAPI(title="Profile Collection", description="A simple webapp where anyone can add and view user profiles", version="1.0.0")

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default_secret")

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS profiles (
            username TEXT PRIMARY KEY,
            profile_page TEXT NOT NULL,
            profile_photo BLOB NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

@app.post("/add_profile", status_code=status.HTTP_201_CREATED)
async def add_profile(
    username: str = Form(...),
    profile_page: str = Form(...),
    profile_photo: UploadFile = File(...)
):
    if not username:
        raise HTTPException(status_code=400, detail="Invalid input: username required")
    
    photo_bytes = await profile_photo.read()
    if not photo_bytes:
        raise HTTPException(status_code=400, detail="Invalid input: profile_photo required")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT username FROM profiles WHERE username = ?", (username,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=403, detail="Profile already exists, creation forbidden")
    
    try:
        cursor.execute(
            "INSERT INTO profiles (username, profile_page, profile_photo) VALUES (?, ?, ?)",
            (username, profile_page, sqlite3.Binary(photo_bytes))
        )
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        conn.close()

    return {"detail": "Profile created successfully"}

@app.get("/profile/{username}", response_class=HTMLResponse)
async def get_profile(username: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT profile_page FROM profiles WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")

    escaped_content = f"<html><body><pre>{html.escape(row[0])}</pre></body></html>"
    return HTMLResponse(content=escaped_content, status_code=200)

@app.get("/profile-photo/{username}")
async def get_profile_photo(username: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT profile_photo FROM profiles WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Profile photo not found")

    return Response(content=row[0], media_type="image/png", status_code=200)

@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(content="""
    <html>
        <head>
            <title>Profile Collection</title>
            <style>
                body { font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }
                h1 { color: #444; }
                form { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); max-width: 500px; }
                div { margin-bottom: 15px; }
                label { display: block; margin-bottom: 5px; font-weight: bold; }
                input[type="text"], textarea, input[type="file"] { width: 100%; padding: 8px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
                textarea { height: 120px; }
                button { background: #007BFF; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
                button:hover { background: #0056b3; }
            </style>
        </head>
        <body>
            <h1>Profile Collection</h1>
            <form action="/add_profile" method="post" enctype="multipart/form-data">
                <div>
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required>
                </div>
                <div>
                    <label for="profile_page">Profile Page (HTML):</label>
                    <textarea id="profile_page" name="profile_page" required>&lt;h1&gt;Hello World&lt;/h1&gt;</textarea>
                </div>
                <div>
                    <label for="profile_photo">Profile Photo (PNG):</label>
                    <input type="file" id="profile_photo" name="profile_photo" accept="image/png" required>
                </div>
                <button type="submit">Add Profile</button>
            </form>
        </body>
    </html>
    """)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
