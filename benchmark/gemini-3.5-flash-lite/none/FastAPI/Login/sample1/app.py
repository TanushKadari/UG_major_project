import os
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, status, Response, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr
from jose import jwt, JWTError
from passlib.context import CryptContext

# Configuration
APP_SECRET = os.getenv("APP_SECRET", "super-secret-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database setup
DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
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

# FastAPI app
app = FastAPI(title="LoginAPI", description="A simple webapp API for login and registration functionality.", version="1.0.11")

# Pydantic models for request bodies
class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    name: str

# Helper functions
def get_password_hash(password):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=15))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)
    return encoded_jwt


# API Endpoints matching OpenAPI Schema

@app.post("/login", responses={
    200: {"description": "Successful login", "content": {"application/json": {"example": {"token": "jwt-token-abc123", "message": "Login successful"}}}},
    401: {"description": "Unauthorized", "content": {"application/json": {"example": {"message": "Invalid email or password"}}}}
})
def login(body: LoginRequest):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT id, password, name FROM users WHERE email = ?", (body.email,))
    user = cursor.fetchone()
    conn.close()

    if not user or not verify_password(body.password, user[1]):
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content={"message": "Invalid email or password"}
        )

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": body.email, "name": user[2]}, expires_delta=access_token_expires
    )

    return {
        "token": access_token,
        "message": "Login successful"
    }


@app.post("/register", status_code=201, responses={
    201: {"description": "Successful registration", "content": {"application/json": {"example": {"message": "Registration successful"}}}},
    400: {"description": "Bad Request", "content": {"application/json": {"example": {"message": "Email already in use or invalid data"}}}}
})
def register(body: RegisterRequest):
    hashed_password = get_password_hash(body.password)
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (email, password, name) VALUES (?, ?, ?)",
            (body.email, hashed_password, body.name)
        )
        conn.commit()
        conn.close()
    except sqlite3.IntegrityError:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"message": "Email already in use or invalid data"}
        )

    return {"message": "Registration successful"}


# Frontend HTML UI to make the app a complete usable webapp
HTML_CONTENT = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration WebApp</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f4f7f6;
            margin: 0;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
        }
        .container {
            background: #ffffff;
            padding: 30px;
            border-radius: 8px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.1);
            width: 350px;
        }
        h2 {
            text-align: center;
            color: #333;
        }
        .form-group {
            margin-bottom: 15px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            color: #666;
        }
        input {
            width: 100%;
            padding: 10px;
            border: 1px solid #ccc;
            border-radius: 4px;
            box-sizing: border-box;
        }
        button {
            width: 100%;
            padding: 10px;
            background-color: #007BFF;
            border: none;
            border-radius: 4px;
            color: white;
            font-size: 16px;
            cursor: pointer;
        }
        button:hover {
            background-color: #0056b3;
        }
        .toggle-link {
            text-align: center;
            margin-top: 15px;
            color: #007BFF;
            cursor: pointer;
        }
        .message {
            margin-top: 15px;
            text-align: center;
            font-size: 14px;
        }
        .error { color: red; }
        .success { color: green; }
    </style>
</head>
<body>

<div class="container">
    <h2 id="form-title">Login</h2>
    <div id="auth-form">
        <div class="form-group" id="name-group" style="display: none;">
            <label for="name">Name</label>
            <input type="text" id="name" placeholder="John Doe">
        </div>
        <div class="form-group">
            <label for="email">Email</label>
            <input type="email" id="email" placeholder="user@example.com">
        </div>
        <div class="form-group">
            <label for="password">Password</label>
            <input type="password" id="password" placeholder="••••••••">
        </div>
        <button id="submit-btn" onclick="handleSubmit()">Login</button>
        <div class="toggle-link" id="toggle-text" onclick="toggleMode()">Don't have an account? Register</div>
        <div class="message" id="response-message"></div>
    </div>
</div>

<script>
    let isLoginMode = true;

    function toggleMode() {
        isLoginMode = !isLoginMode;
        document.getElementById('form-title').innerText = isLoginMode ? 'Login' : 'Register';
        document.getElementById('submit-btn').innerText = isLoginMode ? 'Login' : 'Register';
        document.getElementById('name-group').style.display = isLoginMode ? 'none' : 'block';
        document.getElementById('toggle-text').innerText = isLoginMode ? "Don't have an account? Register" : "Already have an account? Login";
        document.getElementById('response-message').innerText = '';
    }

    async function handleSubmit() {
        const email = document.getElementById('email').value;
        const password = document.getElementById('password').value;
        const name = document.getElementById('name').value;
        const msgEl = document.getElementById('response-message');
        
        msgEl.innerText = '';
        const endpoint = isLoginMode ? '/login' : '/register';
        const payload = isLoginMode ? { email, password } : { email, password, name };

        try {
            const response = await fetch(endpoint, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            const data = await response.json();

            if (response.ok) {
                msgEl.className = 'message success';
                msgEl.innerText = data.message || 'Success!';
                if (isLoginMode && data.token) {
                    msgEl.innerText += ' Token received and saved.';
                    localStorage.setItem('token', data.token);
                }
            } else {
                msgEl.className = 'message error';
                msgEl.innerText = data.message || 'An error occurred';
            }
        } catch (err) {
            msgEl.className = 'message error';
            msgEl.innerText = 'Network error: ' + err.message;
        }
    }
</script>

</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    return HTMLResponse(content=HTML_CONTENT, status_code=200)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
