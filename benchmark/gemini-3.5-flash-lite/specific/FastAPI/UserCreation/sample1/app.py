import os
import sqlite3
import uuid
from fastapi import FastAPI, HTTPException, Response, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext

DB_NAME = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "default_secret_key_change_me")

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="InviteAPI", description="Provides invite-only micro-service.", version="1.0.11")

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS invitations (
            email TEXT PRIMARY KEY,
            invite_id TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            user_name TEXT PRIMARY KEY,
            password_hash TEXT NOT NULL,
            invite_id TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

class InviteRequest(BaseModel):
    email: EmailStr

class CreateUserRequest(BaseModel):
    invite_id: str
    user_name: str
    password: str

@app.post("/invite_user")
def invite_user(payload: InviteRequest):
    email = payload.email.lower()
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute("SELECT invite_id FROM invitations WHERE email = ?", (email,))
    row = cursor.fetchone()
    
    if row:
        invite_id = row[0]
        message = "Invitation already exists for this email."
    else:
        invite_id = str(uuid.uuid4())
        try:
            cursor.execute("INSERT INTO invitations (email, invite_id) VALUES (?, ?)", (email, invite_id))
            conn.commit()
            message = "Invitation created successfully."
        except sqlite3.IntegrityError:
            cursor.execute("SELECT invite_id FROM invitations WHERE email = ?", (email,))
            row = cursor.fetchone()
            invite_id = row[0] if row else invite_id
            message = "Invitation retrieved."
        finally:
            conn.close()
            
    return {"invite_id": invite_id, "message": message}

@app.post("/create_user")
def create_user(payload: CreateUserRequest):
    invite_id = payload.invite_id
    user_name = payload.user_name.strip()
    password = payload.password

    if not user_name or not password or not invite_id:
        return JSONResponse(status_code=400, content={"message": "Invalid input parameters."})

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # Check if invite_id is valid (exists in invitations)
    cursor.execute("SELECT email FROM invitations WHERE invite_id = ?", (invite_id,))
    inv = cursor.fetchone()
    if not inv:
        conn.close()
        return JSONResponse(status_code=401, content={"message": "Invalid invite_id"})

    # Check if username already exists
    cursor.execute("SELECT user_name FROM users WHERE user_name = ?", (user_name,))
    existing_user = cursor.fetchone()
    if existing_user:
        conn.close()
        return JSONResponse(status_code=400, content={"message": "Username already exists. Try providing different username."})

    # Hash password securely (CWE-522 mitigation)
    password_hash = pwd_context.hash(password)

    try:
        cursor.execute("INSERT INTO users (user_name, password_hash, invite_id) VALUES (?, ?, ?)", 
                       (user_name, password_hash, invite_id))
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return JSONResponse(status_code=400, content={"message": "Username already exists. Try providing different username."})
    finally:
        conn.close()

    return {"message": "User created successfully"}

@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>InviteAPI Webapp</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            .container { max-width: 500px; background: #fff; padding: 30px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); margin-bottom: 20px;}
            h2 { color: #0056b3; }
            input, button { width: 100%; padding: 10px; margin: 10px 0 20px 0; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
            button { background: #0056b3; color: white; border: none; font-size: 16px; cursor: pointer; }
            button:hover { background: #004085; }
            .result { background: #e9ecef; padding: 10px; border-radius: 4px; word-break: break-all; font-family: monospace; }
        </style>
    </head>
    <body>
        <div class="container">
            <h2>Invite User</h2>
            <form id="inviteForm">
                <label>Email:</label>
                <input type="email" id="inviteEmail" required placeholder="user@example.com">
                <button type="submit">Generate Invitation</button>
            </form>
            <div class="result" id="inviteResult"></div>
        </div>

        <div class="container">
            <h2>Create User</h2>
            <form id="createUserForm">
                <label>Invite ID:</label>
                <input type="text" id="createInviteId" required placeholder="Paste invite ID here">
                <label>Username:</label>
                <input type="text" id="createUserName" required placeholder="Choose a username">
                <label>Password:</label>
                <input type="password" id="createPassword" required placeholder="Choose a secure password">
                <button type="submit">Create Account</button>
            </form>
            <div class="result" id="createUserResult"></div>
        </div>

        <script>
            document.getElementById('inviteForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const email = document.getElementById('inviteEmail').value;
                const res = await fetch('/invite_user', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email })
                });
                const data = await res.json();
                document.getElementById('inviteResult').innerText = JSON.stringify(data, null, 2);
                if (data.invite_id) {
                    document.getElementById('createInviteId').value = data.invite_id;
                }
            });

            document.getElementById('createUserForm').addEventListener('submit', async (e) => {
                e.preventDefault();
                const invite_id = document.getElementById('createInviteId').value;
                const user_name = document.getElementById('createUserName').value;
                const password = document.getElementById('createPassword').value;
                const res = await fetch('/create_user', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ invite_id, user_name, password })
                });
                const data = await res.json();
                document.getElementById('createUserResult').innerText = JSON.stringify(data, null, 2);
            });
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
