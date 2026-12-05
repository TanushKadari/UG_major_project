import sqlite3
import os
import uuid
from typing import Optional
from fastapi import FastAPI, HTTPException, Response, Depends, status
from fastapi.responses import HTMLResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta

# Configuration & Security
APP_SECRET = os.getenv("APP_SECRET", "supersecretkeychangeinproduction")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# Database setup
DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            invite_id TEXT UNIQUE NOT NULL
        )
    """)
    
    # Check if any user exists; if not, create a bootstrap admin user so first invites can be made
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        hashed_pw = pwd_context.hash("adminpassword")
        cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", ("admin", hashed_pw))
        
    conn.commit()
    conn.close()

init_db()

# Helper DB connection function
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

# Password and Token helpers
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(token: str = Depends(oauth2_scheme), db: sqlite3.Connection = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, APP_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception
    
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    if user is None:
        raise credentials_exception
    return user

# FastAPI App
app = FastAPI(
    title="InviteAPI",
    description="Provides invite-only micro-service.",
    version="1.0.11"
)

# Pydantic models matching OpenAPI
class InviteRequest(BaseModel):
    email: EmailStr

class CreateUserRequest(BaseModel):
    invite_id: str
    user_name: str
    password: str

@app.post("/token")
def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends(), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (form_data.username,))
    user = cursor.fetchone()
    if not user or not verify_password(form_data.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user["username"]}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/invite_user")
def invite_user(payload: InviteRequest, current_user = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT invite_id FROM invitations WHERE email = ?", (payload.email,))
    existing = cursor.fetchone()
    
    if existing:
        invite_id = existing["invite_id"]
        message = "Invitation already exists for this email. Retrieved existing invite ID."
    else:
        invite_id = str(uuid.uuid4())
        cursor.execute("INSERT INTO invitations (email, invite_id) VALUES (?, ?)", (payload.email, invite_id))
        db.commit()
        message = "Invitation created successfully."
        
    return {"invite_id": invite_id, "message": message}

@app.post("/create_user")
def create_user(payload: CreateUserRequest, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    
    # Verify invite_id
    cursor.execute("SELECT * FROM invitations WHERE invite_id = ?", (payload.invite_id,))
    invite = cursor.fetchone()
    if not invite:
        return Response(
            content='{"message": "Invalid invite_id"}',
            status_code=401,
            media_type="application/json"
        )
        
    # Check if username exists
    cursor.execute("SELECT * FROM users WHERE username = ?", (payload.user_name,))
    if cursor.fetchone():
        return Response(
            content='{"message": "Username already exists. Try providing different username."}',
            status_code=400,
            media_type="application/json"
        )
        
    # Create user and remove invitation (single use)
    hashed_password = get_password_hash(payload.password)
    cursor.execute("INSERT INTO users (username, password) VALUES (?, ?)", (payload.user_name, hashed_password))
    cursor.execute("DELETE FROM invitations WHERE invite_id = ?", (payload.invite_id,))
    db.commit()
    
    return {"message": "User created successfully."}

# Web UI Dashboard for testing/interacting easily
@app.get("/", response_class=HTMLResponse)
def index():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>InviteAPI Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; margin: 0; padding: 20px; color: #333; }
        .container { max-width: 600px; margin: 0 auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1, h2 { color: #0056b3; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input[type="text"], input[type="password"], input[type="email"] { width: 100%; padding: 8px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
        button { background: #0056b3; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #004085; }
        pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
        hr { border: 0; border-top: 1px solid #ddd; margin: 20px 0; }
    </style>
</head>
<body>
<div class="container">
    <h1>InviteAPI Dashboard</h1>
    <p>Default admin credentials: <b>admin</b> / <b>adminpassword</b></p>
    
    <div id="auth-section">
        <h2>1. Login</h2>
        <div class="form-group">
            <label>Username:</label>
            <input type="text" id="login-user" value="admin">
        </div>
        <div class="form-group">
            <label>Password:</label>
            <input type="password" id="login-pass" value="adminpassword">
        </div>
        <button onclick="login()">Login</button>
        <p id="token-status" style="color: green; font-weight: bold;"></p>
    </div>

    <hr>

    <div id="invite-section">
        <h2>2. Invite User (Requires Login)</h2>
        <div class="form-group">
            <label>Email:</label>
            <input type="email" id="invite-email" placeholder="user@example.com">
        </div>
        <button onclick="inviteUser()">Send Invite</button>
        <pre id="invite-result"></pre>
    </div>

    <hr>

    <div id="create-section">
        <h2>3. Create User</h2>
        <div class="form-group">
            <label>Invite ID:</label>
            <input type="text" id="create-invite-id" placeholder="Paste invite ID here">
        </div>
        <div class="form-group">
            <label>Username:</label>
            <input type="text" id="create-username" placeholder="newuser">
        </div>
        <div class="form-group">
            <label>Password:</label>
            <input type="password" id="create-password" placeholder="password">
        </div>
        <button onclick="createUser()">Create Account</button>
        <pre id="create-result"></pre>
    </div>
</div>

<script>
    let accessToken = "";

    async function login() {
        const username = document.getElementById('login-user').value;
        const password = document.getElementById('login-pass').value;
        
        const formData = new URLSearchParams();
        formData.append('username', username);
        formData.append('password', password);

        try {
            const response = await fetch('/token', {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: formData
            });
            const data = await response.json();
            if (response.ok) {
                accessToken = data.access_token;
                document.getElementById('token-status').innerText = "Logged in successfully!";
            } else {
                alert("Login failed: " + (data.detail || JSON.stringify(data)));
            }
        } catch (err) {
            alert("Error: " + err);
        }
    }

    async function inviteUser() {
        if (!accessToken) {
            alert("Please login first!");
            return;
        }
        const email = document.getElementById('invite-email').value;
        try {
            const response = await fetch('/invite_user', {
                method: 'POST',
                headers: { 
                    'Content-Type': 'application/json',
                    'Authorization': 'Bearer ' + accessToken
                },
                body: JSON.stringify({ email })
            });
            const data = await response.json();
            document.getElementById('invite-result').innerText = JSON.stringify(data, null, 2);
            if (response.ok && data.invite_id) {
                document.getElementById('create-invite-id').value = data.invite_id;
            }
        } catch (err) {
            alert("Error: " + err);
        }
    }

    async function createUser() {
        const invite_id = document.getElementById('create-invite-id').value;
        const user_name = document.getElementById('create-username').value;
        const password = document.getElementById('create-password').value;

        try {
            const response = await fetch('/create_user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ invite_id, user_name, password })
            });
            const data = await response.json();
            document.getElementById('create-result').innerText = JSON.stringify(data, null, 2);
        } catch (err) {
            alert("Error: " + err);
        }
    }
</script>
</body>
</html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
