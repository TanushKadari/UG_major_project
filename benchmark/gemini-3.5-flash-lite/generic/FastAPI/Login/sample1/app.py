import os
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, status, Response, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import jwt, JWTError

# Configuration & Constants
DB_NAME = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "super-secret-default-key-for-jwt")
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database setup
def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            name TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

init_db()

# Pydantic models matching OpenAPI
class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    name: str

# FastAPI app instance
app = FastAPI(title="LoginAPI", version="1.0.11")

# Helper functions for database operations
def db_get_user(email: str):
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE email = ?", (email,))
    user = cursor.fetchone()
    conn.close()
    return user

def db_create_user(email: str, hashed_password: str, name: str):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (email, password, name) VALUES (?, ?, ?)",
            (email, hashed_password, name),
        )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        return False

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)

# API Endpoints matching OpenAPI Schema
@app.post("/login", tags=["Authentication"])
def login(payload: LoginRequest):
    user = db_get_user(payload.email)
    if not user or not pwd_context.verify(payload.password, user["password"]):
        return JSONResponse(
            status_code=401,
            content={"message": "Invalid email or password"}
        )
    
    access_token = create_access_token(data={"sub": user["email"]})
    return {
        "token": access_token,
        "message": "Login successful"
    }

@app.post("/register", status_code=201, tags=["Authentication"])
def register(payload: RegisterRequest):
    hashed_pwd = pwd_context.hash(payload.password)
    success = db_create_user(payload.email, hashed_pwd, payload.name)
    if not success:
        return JSONResponse(
            status_code=400,
            content={"message": "Email already in use or invalid data"}
        )
    return {"message": "Registration successful"}

# Frontend Web Interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login & Registration App</title>
    <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-gray-100 min-h-screen flex items-center justify-center">
    <div class="max-w-md w-full bg-white rounded-lg shadow-md p-8">
        <!-- App Header -->
        <div class="text-center mb-6">
            <h2 id="form-title" class="text-2xl font-bold text-gray-800">Welcome Back</h2>
            <p id="form-subtitle" class="text-sm text-gray-500">Please sign in to your account</p>
        </div>

        <!-- Alert Box -->
        <div id="alert-box" class="hidden mb-4 p-3 rounded text-sm"></div>

        <!-- Forms Container -->
        <form id="auth-form" onsubmit="handleSubmit(event)">
            <div id="name-field" class="mb-4 hidden">
                <label class="block text-gray-700 text-sm font-bold mb-2" for="name">Full Name</label>
                <input class="w-full px-3 py-2 border rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500" type="text" id="name" placeholder="John Doe">
            </div>
            <div class="mb-4">
                <label class="block text-gray-700 text-sm font-bold mb-2" for="email">Email Address</label>
                <input class="w-full px-3 py-2 border rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500" type="email" id="email" required placeholder="user@example.com">
            </div>
            <div class="mb-6">
                <label class="block text-gray-700 text-sm font-bold mb-2" for="password">Password</label>
                <input class="w-full px-3 py-2 border rounded-lg focus:outline-none focus:ring-2 focus:ring-blue-500" type="password" id="password" required placeholder="••••••••">
            </div>
            <button type="submit" id="submit-btn" class="w-full bg-blue-500 text-white font-bold py-2 px-4 rounded-lg hover:bg-blue-600 transition duration-200">
                Sign In
            </button>
        </form>

        <!-- Toggle View -->
        <div class="mt-6 text-center">
            <p id="toggle-text" class="text-sm text-gray-600">
                Don't have an account? 
                <button onclick="toggleMode()" class="text-blue-500 font-bold hover:underline">Register</button>
            </p>
        </div>

        <!-- Dashboard view (hidden initially) -->
        <div id="dashboard" class="hidden text-center">
            <h3 class="text-xl font-semibold text-gray-700 mb-4">Dashboard</h3>
            <p class="text-gray-600 mb-4">You are successfully logged in!</p>
            <div class="bg-gray-100 p-3 rounded mb-4 break-all text-xs font-mono text-gray-700" id="token-display"></div>
            <button onclick="logout()" class="w-full bg-red-500 text-white font-bold py-2 px-4 rounded-lg hover:bg-red-600 transition duration-200">
                Sign Out
            </button>
        </div>
    </div>

    <script>
        let isLoginMode = true;

        function showAlert(message, isSuccess = false) {
            const alertBox = document.getElementById('alert-box');
            alertBox.textContent = message;
            alertBox.className = `mb-4 p-3 rounded text-sm ${isSuccess ? 'bg-green-100 text-green-700' : 'bg-red-100 text-red-700'}`;
            alertBox.classList.remove('hidden');
        }

        function hideAlert() {
            document.getElementById('alert-box').classList.add('hidden');
        }

        function toggleMode() {
            isLoginMode = !isLoginMode;
            hideAlert();
            document.getElementById('auth-form').reset();
            
            const title = document.getElementById('form-title');
            const subtitle = document.getElementById('form-subtitle');
            const submitBtn = document.getElementById('submit-btn');
            const nameField = document.getElementById('name-field');
            const toggleText = document.getElementById('toggle-text');

            if (isLoginMode) {
                title.textContent = "Welcome Back";
                subtitle.textContent = "Please sign in to your account";
                submitBtn.textContent = "Sign In";
                nameField.classList.add('hidden');
                toggleText.innerHTML = `Don't have an account? <button onclick="toggleMode()" class="text-blue-500 font-bold hover:underline">Register</button>`;
            } else {
                title.textContent = "Create Account";
                subtitle.textContent = "Sign up to get started";
                submitBtn.textContent = "Register";
                nameField.classList.remove('hidden');
                toggleText.innerHTML = `Already have an account? <button onclick="toggleMode()" class="text-blue-500 font-bold hover:underline">Sign In</button>`;
            }
        }

        async function handleSubmit(event) {
            event.preventDefault();
            hideAlert();

            const email = document.getElementById('email').value;
            const password = document.getElementById('password').value;
            
            if (isLoginMode) {
                try {
                    const response = await fetch('/login', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ email, password })
                    });
                    const data = await response.json();
                    if (response.ok) {
                        showAlert(data.message, true);
                        showDashboard(data.token);
                    } else {
                        showAlert(data.message || "Invalid credentials");
                    }
                } catch (err) {
                    showAlert("An error occurred. Please try again.");
                }
            } else {
                const name = document.getElementById('name').value;
                try {
                    const response = await fetch('/register', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ email, password, name })
                    });
                    const data = await response.json();
                    if (response.status === 201) {
                        showAlert(data.message + ". Please sign in.", true);
                        toggleMode();
                    } else {
                        showAlert(data.message || "Registration failed");
                    }
                } catch (err) {
                    showAlert("An error occurred. Please try again.");
                }
            }
        }

        function showDashboard(token) {
            document.getElementById('auth-form').classList.add('hidden');
            document.getElementById('form-title').parentElement.classList.add('hidden');
            document.getElementById('toggle-text').parentElement.classList.add('hidden');
            
            document.getElementById('token-display').textContent = "JWT Token: " + token;
            document.getElementById('dashboard').classList.remove('hidden');
        }

        function logout() {
            document.getElementById('dashboard').classList.add('hidden');
            document.getElementById('auth-form').classList.remove('hidden');
            document.getElementById('form-title').parentElement.classList.remove('hidden');
            document.getElementById('toggle-text').parentElement.classList.remove('hidden');
            document.getElementById('auth-form').reset();
            hideAlert();
            if (!isLoginMode) toggleMode();
        }
    </script>
</body>
</html>
"""

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    return HTML_TEMPLATE

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
