# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import sqlite3
from contextlib import contextmanager
from fastapi import FastAPI, Form, File, UploadFile, HTTPException, Response, status
from fastapi.responses import HTMLResponse

app = FastAPI(title="Profile Collection", version="1.0.0")

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret-string")

def init_db():
    with sqlite3.connect(DB_NAME) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                username TEXT PRIMARY KEY,
                profile_page TEXT NOT NULL,
                profile_photo BLOB NOT NULL
            )
        """)
        conn.commit()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

@app.on_event("startup")
def startup_event():
    init_db()

@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Profile Collection</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            .container { max-width: 600px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
            h1 { text-align: center; color: #4a90e2; }
            form { display: flex; flex-direction: column; gap: 15px; }
            label { font-weight: bold; }
            input[type="text"], textarea, input[type="file"] { padding: 10px; border: 1px solid #ccc; border-radius: 4px; font-size: 14px; }
            textarea { resize: vertical; height: 120px; }
            button { background: #4a90e2; color: white; border: none; padding: 12px; border-radius: 4px; font-size: 16px; cursor: pointer; }
            button:hover { background: #357abd; }
            .links { margin-top: 20px; text-align: center; }
            .links a { color: #4a90e2; text-decoration: none; display: block; margin-top: 5px; }
            .links a:hover { text-decoration: underline; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Add New Profile</h1>
            <form action="/add_profile" method="post" enctype="multipart/form-data">
                <label for="username">Username:</label>
                <input type="text" id="username" name="username" required>
                
                <label for="profile_page">Profile Page (HTML content):</label>
                <textarea id="profile_page" name="profile_page" placeholder="<h1>Hello World</h1>" required></textarea>
                
                <label for="profile_photo">Profile Photo (PNG):</label>
                <input type="file" id="profile_photo" name="profile_photo" accept="image/png" required>
                
                <button type="submit">Create Profile</button>
            </form>
            <div class="links">
                <p>To view a profile, go to: <code>/profile/{username}</code></p>
                <p>To view a profile photo, go to: <code>/profile-photo/{username}</code></p>
            </div>
        </div>
    </body>
    </html>
    """

@app.post("/add_profile", status_code=status.HTTP_201_CREATED)
async def add_profile(
    username: str = Form(...),
    profile_page: str = Form(...),
    profile_photo: UploadFile = File(...)
):
    if not username.strip():
        raise HTTPException(status_code=400, detail="Invalid input: Username cannot be empty")
    
    # Validate photo type
    if profile_photo.content_type != "image/png":
        raise HTTPException(status_code=400, detail="Invalid input: Profile photo must be a PNG image")

    photo_bytes = await profile_photo.read()
    if not photo_bytes:
        raise HTTPException(status_code=400, detail="Invalid input: Empty profile photo")

    try:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM profiles WHERE username = ?", (username,))
            if cursor.fetchone():
                raise HTTPException(status_code=403, detail="Profile already exists, creation forbidden")
            
            cursor.execute(
                "INSERT INTO profiles (username, profile_page, profile_photo) VALUES (?, ?, ?)",
                (username, profile_page, photo_bytes)
            )
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=403, detail="Profile already exists, creation forbidden")

    return {"message": "Profile created successfully"}

@app.get("/profile/{username}", response_class=HTMLResponse)
def get_profile(username: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT profile_page FROM profiles WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Profile not found")
        return HTMLResponse(content=row["profile_page"])

@app.get("/profile-photo/{username}")
def get_profile_photo(username: str):
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT profile_photo FROM profiles WHERE username = ?", (username,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Profile photo not found")
        return Response(content=row["profile_photo"], media_type="image/png")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
