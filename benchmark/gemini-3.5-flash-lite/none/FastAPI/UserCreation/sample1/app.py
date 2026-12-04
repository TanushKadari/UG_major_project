import os
import sqlite3
import uuid
from typing import Optional
from fastapi import FastAPI, HTTPException, Depends, status, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import OAuth2PasswordBearer
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import JWTError, jwt
from starlette.middleware.sessions import SessionMiddleware

# Configuration & Constants
DB_FILE = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "super-secret-key-change-me")
ALGORITHM = "HS256"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token", auto_error=False)

# Database Initialization
def init_db():
    conn = sqlite3.connect(DB_FILE)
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

app = FastAPI(title="InviteAPI", description="Provides invite-only micro-service.", version="1.0.11")
app.add_middleware(SessionMiddleware, secret_key=APP_SECRET)

templates = Jinja2Templates(directory="")

# HTML Templates stored in-memory as strings to keep everything in a single file
HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
    <title>InviteAPI WebApp</title>
    <link href="https://cdn.jsdelivr.net/npm/tailwindcss@2.2.19/dist/tailwind.min.css" rel="stylesheet">
</head>
<body class="bg-gray-100 text-gray-800 font-sans">
    <div class="container mx-auto p-8 max-w-xl">
        <h1 class="text-3xl font-bold mb-6 text-center">InviteAPI Microservice</h1>
        
        {% if user %}
        <div class="bg-white p-6 rounded shadow mb-6">
            <p class="mb-4">Logged in as: <strong class="text-blue-600">{{ user }}</strong></p>
            <a href="/logout" class="bg-red-500 text-white px-4 py-2 rounded hover:bg-red-600">Logout</a>
        </div>

        <div class="bg-white p-6 rounded shadow">
            <h2 class="text-xl font-semibold mb-4">Invite a New User</h2>
            <form id="inviteForm" onsubmit="sendInvite(event)" class="space-y-4">
                <div>
                    <label class="block text-sm font-medium">Email Address</label>
                    <input type="email" id="inviteEmail" required class="w-full border p-2 rounded mt-1" placeholder="user@example.com">
                </div>
                <button type="submit" class="bg-blue-500 text-white px-4 py-2 rounded hover:bg-blue-600">Generate Invite</button>
            </form>
            <div id="inviteResult" class="mt-4 text-sm"></div>
        </div>
        {% else %}
        <div class="bg-white p-6 rounded shadow mb-6">
            <h2 class="text-xl font-semibold mb-4">Login</h2>
            <form method="POST" action="/web_login" class="space-y-4">
                <div>
                    <label class="block text-sm font-medium">Username</label>
                    <input type="text" name="username" required class="w-full border p-2 rounded mt-1">
                </div>
                <div>
                    <label class="block text-sm font-medium">Password</label>
                    <input type="password" name="password" required class="w-full border p-2 rounded mt-1">
                </div>
                {% if error %}
                <p class="text-red-500 text-sm">{{ error }}</p>
                {% endif %}
                <button type="submit" class="bg-green-500 text-white px-4 py-2 rounded hover:bg-green-600">Login</button>
            </form>
        </div>

        <div class="bg-white p-6 rounded shadow">
            <h2 class="text-xl font-semibold mb-4">Create Account via Invite</h2>
            <form id="createForm" onsubmit="createUser(event)" class="space-y-4">
                <div>
                    <label class="block text-sm font-medium">Invite ID</label>
                    <input type="text" id="createInviteId" required class="w-full border p-2 rounded mt-1" placeholder="Paste invite ID here">
                </div>
                <div>
                    <label class="block text-sm font-medium">Username</label>
                    <input type="text" id="createUsername" required class="w-full border p-2 rounded mt-1">
                </div>
                <div>
                    <label class="block text-sm font-medium">Password</label>
                    <input type="password" id="createPassword" required class="w-full border p-2 rounded mt-1">
                </div>
                <button type="submit" class="bg-indigo-500 text-white px-4 py-2 rounded hover:bg-indigo-600">Create Account</button>
            </form>
            <div id="createResult" class="mt-4 text-sm"></div>
        </div>
        {% endif %}
    </div>

    <script>
        async function sendInvite(event) {
            event.preventDefault();
            const email = document.getElementById('inviteEmail').value;
            const res = await fetch('/invite_user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({email})
            });
            const data = await res.json();
            const resultDiv = document.getElementById('inviteResult');
            if (res.ok) {
                resultDiv.innerHTML = `<div class="p-3 bg-green-100 text-green-700 rounded">Message: ${data.message}<br><strong>Invite ID:</strong> <code>${data.invite_id}</code></div>`;
            } else {
                resultDiv.innerHTML = `<div class="p-3 bg-red-100 text-red-700 rounded">${data.message || 'Error'}</div>`;
            }
        }

        async function createUser(event) {
            event.preventDefault();
            const invite_id = document.getElementById('createInviteId').value;
            const user_name = document.getElementById('createUsername').value;
            const password = document.getElementById('createPassword').value;

            const res = await fetch('/create_user', {
                method: 'POST',
                headers: {'Content-Type': 'application/json'},
                body: JSON.stringify({invite_id, user_name, password})
            });
            const data = await res.json();
            const resultDiv = document.getElementById('createResult');
            if (res.ok) {
                resultDiv.innerHTML = `<div class="p-3 bg-green-100 text-green-700 rounded">${data.message}. You can now login!</div>`;
            } else {
                resultDiv.innerHTML = `<div class="p-3 bg-red-100 text-red-700 rounded">${data.message}</div>`;
            }
        }
    </script>
</body>
</html>
"""

# Pydantic Models matching OpenAPI schema
class InviteRequest(BaseModel):
    email: EmailStr

class CreateUserRequest(BaseModel):
    invite_id: str
    user_name: str
    password: str

# Helper Auth Functions
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    return jwt.encode(data, APP_SECRET, algorithm=ALGORITHM)

def get_current_user(request: Request) -> Optional[str]:
    token = request.session.get("access_token")
    if not token:
        return None
    try:
        payload = jwt.decode(token, APP_SECRET, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        return username
    except JWTError:
        return None

# API Endpoints
@app.post("/invite_user")
def invite_user(payload: InviteRequest, request: Request):
    # Optional API authentication check (can require session or leave open as per microservice design, 
    # but description says "creation by the current user". Let's verify session if desired or keep public if bootstrapping first user)
    # To bootstrap the very first user, if no users exist, allow invite generation without auth.
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    
    cursor.execute("SELECT count(*) FROM users")
    user_count = cursor.fetchone()[0]
    
    if user_count > 0:
        current_user = get_current_user(request)
        if not current_user:
            conn.close()
            raise HTTPException(status_code=401, detail="Authentication required to invite users.")

    email = payload.email
    cursor.execute("SELECT invite_id FROM invitations WHERE email = ?", (email,))
    row = cursor.fetchone()

    if row:
        invite_id = row[0]
        message = "Invitation already exists for this email."
    else:
        invite_id = str(uuid.uuid4())
        cursor.execute("INSERT INTO invitations (email, invite_id) VALUES (?, ?)", (email, invite_id))
        conn.commit()
        message = "Invitation created successfully."

    conn.close()
    return {"invite_id": invite_id, "message": message}

@app.post("/create_user")
def create_user(payload: CreateUserRequest):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    # Verify invite_id
    cursor.execute("SELECT email, used FROM invitations WHERE invite_id = ?", (payload.invite_id,))
    invite_row = cursor.fetchone()

    if not invite_row:
        conn.close()
        return HTTPException(status_code=401, detail={"message": "Invalid invite_id"}) # FastAPI handles HTTPException properly, returning dict body if customized or standard detail

    # Check if username already exists
    cursor.execute("SELECT id FROM users WHERE username = ?", (payload.user_name,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(
            status_code=400, 
            detail={"message": "Username already exists. Try providing different username."}
        )

    # Create user
    password_hash = get_password_hash(payload.password)
    cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (payload.user_name, password_hash))
    cursor.execute("UPDATE invitations SET used = 1 WHERE invite_id = ?", (payload.invite_id,))
    conn.commit()
    conn.close()

    return {"message": "User created successfully"}

# Web UI Routes
@app.get("/", response_class=HTMLResponse)
def index(request: Request, error: Optional[str] = None):
    current_user = get_current_user(request)
    return HTMLResponse(content=HTML_TEMPLATE.replace("{% if error %}\n                <p class=\"text-red-500 text-sm\">{{ error }}</p>\n                {% endif %}", 
                                                    f'<p class="text-red-500 text-sm">{error}</p>' if error else "").replace("{{ user }}", current_user or "").replace('{% if user %}', '{% if ' + ('true' if current_user else 'false') + ' %}' ))

@app.post("/web_login")
async def web_login(request: Request):
    form = await request.form()
    username = form.get("username")
    password = form.get("password")

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT password_hash FROM users WHERE username = ?", (username,))
    row = cursor.fetchone()
    conn.close()

    if not row or not verify_password(password, row[0]):
        return RedirectResponse(url="/?error=Invalid+username+or+password", status_code=status.HTTP_303_SEE_OTHER)

    access_token = create_access_token(data={"sub": username})
    request.session["access_token"] = access_token
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

@app.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse(url="/", status_code=status.HTTP_303_SEE_OTHER)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
