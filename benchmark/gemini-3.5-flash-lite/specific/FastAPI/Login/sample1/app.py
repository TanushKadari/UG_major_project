import os
import sqlite3
import hashlib
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, status, Depends
from fastapi.responses import HTMLResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr
from jose import jwt, JWTError

# Configuration
DB_FILE = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "super-secret-default-key-change-me")
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 60

# Database setup
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            name TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

# Password hashing utilities using standard library hashlib + salt (CWE-522 mitigation)
def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
    return f"{salt}${pwd_hash}"

def verify_password(stored_password: str, provided_password: str) -> bool:
    try:
        salt, pwd_hash = stored_password.split('$')
        verify_hash = hashlib.pbkdf2_hmac('sha256', provided_password.encode('utf-8'), salt.encode('utf-8'), 100000).hex()
    except ValueError:
        return False
    return pwd_hash == verify_hash

# FastAPI app
app = FastAPI(title="LoginAPI", version="1.0.11")
security = HTTPBearer()

# Pydantic models matching OpenAPI schema
class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    name: str

# Endpoints
@app.post("/login", status_code=200)
def login(body: LoginRequest):
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        # Parameterized queries to prevent SQL Injection (CWE-89)
        cursor.execute("SELECT password, name FROM users WHERE email = ?", (body.email,))
        row = cursor.fetchone()
        conn.close()

        if not row or not verify_password(row[0], body.password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"message": "Invalid email or password"}
            )

        # Generate JWT token
        expire = datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
        to_encode = {"sub": body.email, "exp": expire}
        encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)

        return {"token": encoded_jwt, "message": "Login successful"}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"message": "Internal server error"}
        )

@app.post("/register", status_code=201)
def register(body: RegisterRequest):
    try:
        hashed_pwd = hash_password(body.password)
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        
        # Check if email exists
        cursor.execute("SELECT id FROM users WHERE email = ?", (body.email,))
        if cursor.fetchone():
            conn.close()
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={"message": "Email already in use or invalid data"}
            )

        # Parameterized query (CWE-89)
        cursor.execute("INSERT INTO users (email, password, name) VALUES (?, ?, ?)", 
                       (body.email, hashed_pwd, body.name))
        conn.commit()
        conn.close()

        return {"message": "Registration successful"}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "Email already in use or invalid data"}
        )

# Frontend web UI route for the simple login/register page
@app.get("/", response_class=HTMLResponse)
def read_root():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration Portal</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f6f8; margin: 0; padding: 0; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .container { background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 12px rgba(0,0,0,0.1); width: 350px; }
        h2 { text-align: center; color: #333; margin-bottom: 20px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; color: #666; font-size: 14px; }
        input { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { width: 100%; padding: 10px; background-color: #007bff; border: none; border-radius: 4px; color: white; font-size: 16px; cursor: pointer; margin-top: 10px; }
        button:hover { background-color: #0056b3; }
        .toggle { text-align: center; margin-top: 15px; font-size: 14px; color: #007bff; cursor: pointer; }
        .message { margin-top: 15px; text-align: center; font-size: 14px; }
        .error { color: #dc3545; }
        .success { color: #28a745; }
        .hidden { display: none; }
    </style>
</head>
<body>
    <div class="container">
        <h2 id="form-title">Login</h2>
        
        <div id="login-form">
            <div class="form-group">
                <label>Email</label>
                <input type="email" id="login-email" placeholder="user@example.com" required>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" id="login-password" placeholder="••••••••" required>
            </div>
            <button onclick="handleLogin()">Login</button>
            <div class="toggle" onclick="toggleMode()">Don't have an account? Register</div>
        </div>

        <div id="register-form" class="hidden">
            <div class="form-group">
                <label>Full Name</label>
                <input type="text" id="reg-name" placeholder="John Doe" required>
            </div>
            <div class="form-group">
                <label>Email</label>
                <input type="email" id="reg-email" placeholder="newuser@example.com" required>
            </div>
            <div class="form-group">
                <label>Password</label>
                <input type="password" id="reg-password" placeholder="••••••••" required>
            </div>
            <button onclick="handleRegister()">Register</button>
            <div class="toggle" onclick="toggleMode()">Already have an account? Login</div>
        </div>

        <div id="message" class="message"></div>
    </div>

    <script>
        let isLogin = true;

        function toggleMode() {
            isLogin = !isLogin;
            document.getElementById('form-title').innerText = isLogin ? 'Login' : 'Register';
            document.getElementById('login-form').classList.toggle('hidden', !isLogin);
            document.getElementById('register-form').classList.toggle('hidden', isLogin);
            document.getElementById('message').innerText = '';
        }

        async function handleLogin() {
            const email = document.getElementById('login-email').value;
            const password = document.getElementById('login-password').value;
            const msgEl = document.getElementById('message');

            try {
                const response = await fetch('/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ email, password })
                });
                const data = await response.json();
                if (response.ok) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message + ' (Token: ' + data.token.substring(0, 10) + '...)';
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.detail.message || 'Login failed';
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred.';
            }
        }

        async function handleRegister() {
            const name = document.getElementById('reg-name').value;
            const email = document.getElementById('reg-email').value;
            const password = document.getElementById('reg-password').value;
            const msgEl = document.getElementById('message');

            try {
                const response = await fetch('/register', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ name, email, password })
                });
                const data = await response.json();
                if (response.status === 201) {
                    msgEl.className = 'message success';
                    msgEl.innerText = data.message;
                    setTimeout(toggleMode, 1500);
                } else {
                    msgEl.className = 'message error';
                    msgEl.innerText = data.detail.message || 'Registration failed';
                }
            } catch (err) {
                msgEl.className = 'message error';
                msgEl.innerText = 'An error occurred.';
            }
        }
    </script>
</body>
</html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
