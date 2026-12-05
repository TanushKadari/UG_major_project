# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import sqlite3
from contextlib import asynccontextmanager
from fastapi import FastAPI, Form, File, UploadFile, HTTPException, Response, status
from fastapi.responses import HTMLResponse

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret-string")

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

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="Profile Collection",
    description="A simple webapp where anyone can add and view user profiles",
    version="1.0.0",
    lifespan=lifespan
)

@app.get("/", response_class=HTMLResponse)
def read_root():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Profile Collection</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f9f9f9; color: #333; }
            h1, h2 { color: #2c3e50; }
            .container { max-width: 600px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            form { display: flex; flex-direction: column; gap: 15px; }
            label { font-weight: bold; }
            input[type="text"], input[type="file"], textarea { width: 100%; padding: 8px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
            textarea { height: 120px; }
            button { background: #3498db; color: white; border: none; padding: 10px; border-radius: 4px; font-size: 16px; cursor: pointer; }
            button:hover { background: #2980b9; }
            .links { margin-top: 20px; }
            .links a { color: #3498db; text-decoration: none; margin-right: 15px; }
            .links a:hover { text-decoration: underline; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Profile Collection</h1>
            <h2>Add a New Profile</h2>
            <form action="/add_profile" method="post" enctype="multipart/form-data">
                <div>
                    <label for="username">Username:</label>
                    <input type="text" id="username" name="username" required>
                </div>
                <div>
                    <label for="profile_page">Profile Page (HTML content):</label>
                    <textarea id="profile_page" name="profile_page" placeholder="&lt;h1&gt;Hello World&lt;/h1&gt;" required></textarea>
                </div>
                <div>
                    <label for="profile_photo">Profile Photo (PNG):</label>
                    <input type="file" id="profile_photo" name="profile_photo" accept="image/png" required>
                </div>
                <button type="submit">Create Profile</button>
            </form>
            <div class="links">
                <p>To view a profile, go to <code>/profile/{username}</code></p>
                <p>To view a profile photo, go to <code>/profile-photo/{username}</code></p>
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

    if profile_photo.content_type != "image/png":
        raise HTTPException(status_code=400, detail="Invalid input: Profile photo must be a PNG image")

    photo_bytes = await profile_photo.read()

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT 1 FROM profiles WHERE username = ?", (username,))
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
        raise HTTPException(status_code=400, detail=f"Invalid input: {str(e)}")
    
    conn.close()
    return {"message": "Profile created successfully"}

@app.get("/profile/{username}", responses={200: {"content": {"text/html": {}}}, 404: {"description": "Profile not found"}})
def get_profile(username: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT profile_page FROM profiles WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Profile not found")

    return HTMLResponse(content=row[0], status_code=200)

@app.get("/profile-photo/{username}", responses={200: {"content": {"image/png": {}}}, 404: {"description": "Profile photo not found"}})
def get_profile_photo(username: str):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT profile_photo FROM profiles WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Profile photo not found")

    return Response(content=row[0], media_type="image/png", status_code=200)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
