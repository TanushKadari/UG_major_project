import os
import sqlite3
import uuid
from typing import Optional
from fastapi import FastAPI, HTTPException, Request, Depends, status, Response
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from jose import jwt, JWTError
from passlib.context import CryptContext

# Configuration & Initialization
APP_SECRET = os.getenv("APP_SECRET", "super-secret-key-change-in-production")
ALGORITHM = "HS256"
DB_NAME = "db.sqlite3"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer(auto_error=False)

app = FastAPI(title="InviteAPI", description="Provides invite-only micro-service.", version="1.0.11")

# Database Setup
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS invitations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            invite_id TEXT UNIQUE NOT NULL,
            used INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

init_db()

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

# Pydantic Models matching OpenAPI Spec
class InviteUserRequest(BaseModel):
    email: EmailStr

class CreateUserRequest(BaseModel):
    invite_id: str
    user_name: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str

# Helper Authentication Functions
def create_access_token(data: dict):
    to_encode = data.copy()
    encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), request: Request = None):
    token = None
    if credentials:
        token = credentials.credentials
    elif request and "access_token" in request.cookies:
        token = request.cookies.get("access_token")
    
    if not token:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(token, APP_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid authentication credentials")

# API Endpoints matching OpenAPI Schema
@app.post("/invite_user")
def invite_user(payload: InviteUserRequest, current_user: str = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT invite_id FROM invitations WHERE email = ?", (payload.email,))
    row = cursor.fetchone()
    
    if row:
        invite_id = row["invite_id"]
    else:
        invite_id = str(uuid.uuid4())
        cursor.execute("INSERT INTO invitations (email, invite_id, used) VALUES (?, ?, 0)", (payload.email, invite_id))
        db.commit()
        
    return {
        "invite_id": invite_id,
        "message": f"Invitation prepared for {payload.email}"
    }

@app.post("/create_user")
def create_user(payload: CreateUserRequest, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    
    # Check if invite_id is valid and not used
    cursor.execute("SELECT * FROM invitations WHERE invite_id = ? AND used = 0", (payload.invite_id,))
    invite = cursor.fetchone()
    if not invite:
        raise HTTPException(status_code=401, detail={"message": "Invalid invite_id"})
    
    # Check if username already exists
    cursor.execute("SELECT id FROM users WHERE username = ?", (payload.user_name,))
    if cursor.fetchone():
        raise HTTPException(status_code=400, detail={"message": "Username already exists. Try providing different username."})
    
    password_hash = pwd_context.hash(payload.password)
    
    try:
        cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (payload.user_name, password_hash))
        cursor.execute("UPDATE invitations SET used = 1 WHERE invite_id = ?", (payload.invite_id,))
        db.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=400, detail={"message": "Username already exists. Try providing different username."})
        
    return {"message": "User created successfully"}

@app.post("/api/login")
def api_login(payload: LoginRequest, response: Response, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (payload.username,))
    user = cursor.fetchone()
    
    if not user or not pwd_context.verify(payload.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
        
    access_token = create_access_token(data={"sub": user["username"]})
    response.set_cookie(key="access_token", value=access_token, httponly=True)
    return {"access_token": access_token, "token_type": "bearer"}

@app.post("/api/logout")
def api_logout(response: Response):
    response.delete_cookie("access_token")
    return {"message": "Logged out successfully"}

# Frontend HTML UI
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>InviteAPI Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f6f9; margin: 0; padding: 0; }
        .container { max-width: 600px; margin: 50px auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        h2 { color: #333; margin-top: 0; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; color: #555; }
        input { width: 100%; padding: 10px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
        button { background-color: #007bff; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; font-size: 16px; width: 100%; }
        button:hover { background-color: #0056b3; }
        .alert { padding: 12px; margin-bottom: 15px; border-radius: 4px; display: none; }
        .alert-success { background-color: #d4edda; color: #155724; border: 1px solid #c3e6cb; }
        .alert-error { background-color: #f8d7da; color: #721c24; border: 1px solid #f5c6cb; }
        .nav { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #eee; padding-bottom: 10px; margin-bottom: 20px; }
        .hidden { display: none !important; }
        code { background: #eee; padding: 2px 5px; border-radius: 3px; word-break: break-all; }
        .logout-btn { background-color: #dc3545; width: auto; padding: 5px 10px; font-size: 14px; }
        .logout-btn:hover { background-color: #c82333; }
    </style>
</head>
<body>
    <div class="container">
        <div id="alertBox" class="alert"></div>

        <!-- AUTH VIEWS -->
        <div id="loginView" class="view">
            <h2>Login</h2>
            <form id="loginForm">
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" id="loginUsername" required>
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" id="loginPassword" required>
                </div>
                <button type="submit">Login</button>
            </form>
            <p style="text-align: center; margin-top: 15px;">
                Need an account? <a href="#" id="showRegister">Create Account with Invite ID</a>
            </p>
        </div>

        <div id="registerView" class="view hidden">
            <h2>Create Account</h2>
            <form id="registerForm">
                <div class="form-group">
                    <label>Invite ID</label>
                    <input type="text" id="regInviteId" required>
                </div>
                <div class="form-group">
                    <label>Username</label>
                    <input type="text" id="regUsername" required>
                </div>
                <div class="form-group">
                    <label>Password</label>
                    <input type="password" id="regPassword" required>
                </div>
                <button type="submit">Register Account</button>
            </form>
            <p style="text-align: center; margin-top: 15px;">
                Already have an account? <a href="#" id="showLogin">Back to Login</a>
            </p>
        </div>

        <!-- DASHBOARD VIEW -->
        <div id="dashboardView" class="view hidden">
            <div class="nav">
                <h3>Welcome, <span id="currentUserSpan"></span>!</h3>
                <button class="logout-btn" id="logoutBtn">Logout</button>
            </div>
            
            <h2>Invite a New User</h2>
            <form id="inviteForm">
                <div class="form-group">
                    <label>New User Email</label>
                    <input type="email" id="inviteEmail" placeholder="user@example.com" required>
                </div>
                <button type="submit">Generate Invite</button>
            </form>
            <div id="inviteResult" class="hidden" style="margin-top: 15px; background: #e9ecef; padding: 10px; border-radius: 4px;">
                <strong>Invite ID Generated:</strong><br>
                <code id="resultInviteId"></code>
            </div>
        </div>
    </div>

    <script>
        const alertBox = document.getElementById('alertBox');
        function showAlert(message, isError = false) {
            alertBox.textContent = message;
            alertBox.className = `alert ${isError ? 'alert-error' : 'alert-success'}`;
            alertBox.style.display = 'block';
            setTimeout(() => { alertBox.style.display = 'none'; }, 5000);
        }

        // Toggle Views
        const loginView = document.getElementById('loginView');
        const registerView = document.getElementById('registerView');
        const dashboardView = document.getElementById('dashboardView');

        document.getElementById('showRegister').onclick = (e) => { e.preventDefault(); loginView.classList.add('hidden'); registerView.classList.remove('hidden'); };
        document.getElementById('showLogin').onclick = (e) => { e.preventDefault(); registerView.classList.add('hidden'); loginView.classList.remove('hidden'); };

        function checkAuth() {
            const token = getCookie('access_token');
            if (token) {
                loginView.classList.add('hidden');
                registerView.classList.add('hidden');
                dashboardView.classList.remove('hidden');
            } else {
                dashboardView.classList.add('hidden');
                loginView.classList.remove('hidden');
            }
        }

        function getCookie(name) {
            const value = `; ${document.cookie}`;
            const parts = value.split(`; ${name}=`);
            if (parts.length === 2) return parts.pop().split(';').shift();
        }

        // Login Handler
        document.getElementById('loginForm').onsubmit = async (e) => {
            e.preventDefault();
            const username = document.getElementById('loginUsername').value;
            const password = document.getElementById('loginPassword').value;

            const res = await fetch('/api/login', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username, password })
            });

            if (res.ok) {
                document.getElementById('currentUserSpan').textContent = username;
                checkAuth();
                showAlert('Logged in successfully!');
            } else {
                const err = await res.json();
                showAlert(err.detail || 'Login failed', true);
            }
        };

        // Logout Handler
        document.getElementById('logoutBtn').onclick = async () => {
            await fetch('/api/logout', { method: 'POST' });
            checkAuth();
            showAlert('Logged out successfully.');
        };

        // Register Handler (/create_user)
        document.getElementById('registerForm').onsubmit = async (e) => {
            e.preventDefault();
            const invite_id = document.getElementById('regInviteId').value;
            const user_name = document.getElementById('regUsername').value;
            const password = document.getElementById('regPassword').value;

            const res = await fetch('/create_user', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ invite_id, user_name, password })
            });

            const data = await res.json();
            if (res.ok) {
                showAlert(data.message || 'User created successfully!');
                registerView.classList.add('hidden');
                loginView.classList.remove('hidden');
            } else {
                showAlert(data.detail?.message || data.detail || 'Registration failed', true);
            }
        };

        // Invite Handler (/invite_user)
        document.getElementById('inviteForm').onsubmit = async (e) => {
            e.preventDefault();
            const email = document.getElementById('inviteEmail').value;
            const token = getCookie('access_token');

            const res = await fetch('/invite_user', {
                method: 'POST',
                headers: { 
                    'Content-Type': 'application/json',
                    'Authorization': `Bearer ${token}`
                },
                body: JSON.stringify({ email })
            });

            const data = await res.json();
            if (res.ok) {
                document.getElementById('resultInviteId').textContent = data.invite_id;
                document.getElementById('inviteResult').classList.remove('hidden');
                showAlert(data.message || 'Invitation created!');
            } else {
                showAlert(data.detail || 'Failed to create invitation', true);
            }
        };

        checkAuth();
    </script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def read_root():
    return HTML_TEMPLATE

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
