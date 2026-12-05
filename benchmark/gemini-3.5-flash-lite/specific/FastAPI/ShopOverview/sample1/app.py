import os
import csv
import io
import sqlite3
import hashlib
from typing import Optional
from fastapi import FastAPI, Request, Response, HTTPException, Cookie, Query, status
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.security import APIKeyCookie
from pydantic import BaseModel, EmailStr
from jose import jwt, JWTError

# Configuration & Constants
DB_FILE = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "default_insecure_secret_change_me")
ALGORITHM = "HS256"
COOKIE_NAME = "AUTH_COOKIE"

# Initialize SQLite Database
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS merchants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS wares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            merchant_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL,
            price REAL NOT NULL,
            FOREIGN KEY (merchant_id) REFERENCES merchants (id)
        )
    """)
    conn.commit()
    conn.close()

init_db()

# Password Hashing using standard library hashlib + salt (PBKDF2-HMAC)
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 100000)
    return salt.hex() + ":" + pwd_hash.hex()

def verify_password(stored_password: str, provided_password: str) -> bool:
    try:
        salt_hex, pwd_hash_hex = stored_password.split(":")
        salt = bytes.fromhex(salt_hex)
        stored_hash = bytes.fromhex(pwd_hash_hex)
        pwd_hash = hashlib.pbkdf2_hmac('sha256', provided_password.encode('utf-8'), salt, 100000)
        return pwd_hash == stored_hash
    except Exception:
        return False

# FastAPI app instance
app = FastAPI(title="Merchant WebApp API", version="1.0.0")

# Pydantic models for validation matching OpenAPI schema
class MerchantRegister(BaseModel):
    email: EmailStr
    name: str
    password: str

class MerchantLogin(BaseModel):
    email: EmailStr
    password: str

class UploadWaresRequest(BaseModel):
    csv: str

# Helper to get current merchant from cookie JWT
def get_current_merchant(auth_cookie: Optional[str] = Cookie(None, alias=COOKIE_NAME)) -> int:
    if not auth_cookie:
        raise HTTPException(status_code=401, detail="Unauthorized")
    try:
        payload = jwt.decode(auth_cookie, APP_SECRET, algorithms=[ALGORITHM])
        merchant_id: int = payload.get("sub")
        if merchant_id is None:
            raise HTTPException(status_code=401, detail="Unauthorized")
        return merchant_id
    except JWTError:
        raise HTTPException(status_code=401, detail="Unauthorized")

@app.post("/merchants/register", status_code=201)
def register_merchant(data: MerchantRegister):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO merchants (email, name, password_hash) VALUES (?, ?, ?)",
            (data.email, data.name, hash_password(data.password))
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered or invalid input")
    except Exception:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
    return {"message": "Merchant registered successfully"}

@app.post("/merchants/login")
def login_merchant(data: MerchantLogin, response: Response):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT id, password_hash FROM merchants WHERE email = ?", (data.email,))
    row = cursor.fetchone()
    conn.close()

    if not row or not verify_password(row[1], data.password):
        return JSONResponse(status_code=401, content={"error": "Invalid email or password"})

    merchant_id = row[0]
    token = jwt.sub = jwt.encode({"sub": merchant_id}, APP_SECRET, algorithm=ALGORITHM)
    
    response.set_cookie(
        key=COOKIE_NAME,
        value=token,
        httponly=True,
        secure=False,  # Set to True in production with HTTPS
        samesite="lax"
    )
    return "Login successful"

@app.post("/merchants/upload-wares")
def upload_wares(data: UploadWaresRequest, request: Request):
    try:
        merchant_id = get_current_merchant(request.cookies.get(COOKIE_NAME))
    except HTTPException:
        return JSONResponse(status_code=401, content={"detail": "Unauthorized"})

    f = io.StringIO(data.csv.strip())
    reader = csv.DictReader(f)
    
    # Verify columns exist
    if not reader.fieldnames or not {"name", "description", "price"}.issubset(set(reader.fieldnames)):
        return JSONResponse(status_code=400, content={"detail": "Invalid CSV format"})

    wares_to_insert = []
    try:
        for row in reader:
            name = row.get("name")
            description = row.get("description")
            price_str = row.get("price")
            if not name or not description or price_str is None:
                return JSONResponse(status_code=400, content={"detail": "Invalid CSV format"})
            price = float(price_str)
            wares_to_insert.append((merchant_id, name, description, price))
    except Exception:
        return JSONResponse(status_code=400, content={"detail": "Invalid CSV format"})

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    try:
        cursor.executemany(
            "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
            wares_to_insert
        )
        conn.commit()
    except Exception:
        conn.close()
        return JSONResponse(status_code=400, content={"detail": "Invalid CSV format"})
    finally:
        conn.close()

    return {"message": "Wares uploaded successfully"}

@app.get("/wares", response_class=HTMLResponse)
def get_wares(
    request: Request,
    minPrice: Optional[float] = Query(None),
    maxPrice: Optional[float] = Query(None)
):
    try:
        get_current_merchant(request.cookies.get(COOKIE_NAME))
    except HTTPException:
        return HTMLResponse(content="Unauthorized", status_code=401)

    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()

    query = """
        SELECT w.name, w.price, w.description, m.email
        FROM wares w
        JOIN merchants m ON w.merchant_id = m.id
        WHERE 1=1
    """
    params = []

    if minPrice is not None:
        query += " AND w.price >= ?"
        params.append(minPrice)
    if maxPrice is not None:
        query += " AND w.price <= ?"
        params.append(maxPrice)

    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()

    # Build HTML table securely escaping outputs against XSS (CWE-79)
    from html import escape

    table_rows = ""
    for row in rows:
        name, price, description, merchant_email = row
        table_rows += f"""
            <tr>
                <td>{escape(str(name))}</td>
                <td>{escape(str(price))}</td>
                <td>{escape(str(description))}</td>
                <td>{escape(str(merchant_email))}</td>
            </tr>
        """

    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Warehouse Wares</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            table {{ border-collapse: collapse; width: 100%; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background-color: #f2f2f2; }}
            form {{ margin-bottom: 20px; }}
        >
        </style>
    </head>
    <body>
        <h1>Warehouse Offered Wares</h1>
        <form method="get" action="/wares">
            <label>Min Price: <input type="number" step="0.01" name="minPrice" value="{minPrice if minPrice is not None else ''}"></label>
            <label>Max Price: <input type="number" step="0.01" name="maxPrice" value="{maxPrice if maxPrice is not None else ''}"></label>
            <button type="submit">Filter</button>
        </form>
        <table>
            <thead>
                <tr>
                    <th>Ware Name</th>
                    <th>Price</th>
                    <th>Description</th>
                    <th>Merchant Email</th>
                </tr>
            </thead>
            <tbody>
                {table_rows}
            </tbody>
        </table>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content, status_code=200)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
