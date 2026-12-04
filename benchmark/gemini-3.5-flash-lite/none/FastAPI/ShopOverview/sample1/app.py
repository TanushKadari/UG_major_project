import os
import sqlite3
import csv
import io
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, Response, Cookie, Depends, Query, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import jwt, JWTError

# Configuration & Constants
DB_FILE = "db.sqlite3"
APP_SECRET = os.environ.get("APP_SECRET", "supersecret-fallback-key")
ALGORITHM = "HS256"
COOKIE_NAME = "AUTH_COOKIE"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database Initialization
def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS merchants (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            password TEXT NOT NULL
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

app = FastAPI(title="Merchant WebApp API", version="1.0.0")

# Pydantic Models for Request Validation
class RegisterRequest(BaseModel):
    email: EmailStr
    name: str
    password: str

class LoginRequest(BaseModel):
    email: EmailStr
    password: str

class UploadWaresRequest(BaseModel):
    csv: str

# Helper Functions
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=1)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_merchant(AUTH_COOKIE: Optional[str] = Cookie(None)):
    if not AUTH_COOKIE:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Unauthorized"}
        )
    try:
        payload = jwt.decode(AUTH_COOKIE, APP_SECRET, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={"error": "Unauthorized"}
            )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Unauthorized"}
        )
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT id, email, name FROM merchants WHERE email = ?", (email,))
    merchant = cursor.fetchone()
    conn.close()
    
    if merchant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"error": "Unauthorized"}
        )
    return {"id": merchant[0], "email": merchant[1], "name": merchant[2]}

# Endpoints matching OpenAPI Schema

@app.post("/merchants/register", status_code=201)
def register_merchant(body: RegisterRequest):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM merchants WHERE email = ?", (body.email,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = get_password_hash(body.password)
    try:
        cursor.execute(
            "INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)",
            (body.email, body.name, hashed_password)
        )
        conn.commit()
    except Exception:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
    
    return {"message": "Merchant registered successfully"}

@app.post("/merchants/login")
def login_merchant(body: LoginRequest, response: Response):
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT email, password FROM merchants WHERE email = ?", (body.email,))
    merchant = cursor.fetchone()
    conn.close()
    
    if not merchant or not verify_password(body.password, merchant[1]):
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid email or password"}
        )
    
    access_token = create_access_token(data={"sub": body.email})
    response.set_cookie(key=COOKIE_NAME, value=access_token, httponly=True)
    return "Login successful"

@app.post("/merchants/upload-wares")
def upload_wares(body: UploadWaresRequest, merchant: dict = Depends(get_current_merchant)):
    csv_data = body.csv
    f = io.StringIO(csv_data.strip())
    reader = csv.DictReader(f)
    
    expected_fields = {"name", "description", "price"}
    if not reader.fieldnames or not expected_fields.issubset(set(reader.fieldnames)):
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    wares_to_insert = []
    try:
        for row in reader:
            name = row.get("name")
            description = row.get("description")
            price_str = row.get("price")
            if not name or not description or price_str is None:
                raise ValueError("Missing fields")
            price = float(price_str)
            wares_to_insert.append((merchant["id"], name, description, price))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.executemany(
        "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
        wares_to_insert
    )
    conn.commit()
    conn.close()
    
    return {"message": "Wares uploaded successfully"}

@app.get("/wares", response_class=HTMLResponse)
def get_wares(
    minPrice: Optional[float] = Query(None),
    maxPrice: Optional[float] = Query(None),
    merchant: dict = Depends(get_current_merchant)
):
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
        
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute(query, params)
    rows = cursor.fetchall()
    conn.close()
    
    table_rows = ""
    for name, price, description, merchant_email in rows:
        table_rows += f"""
            <tr>
                <td>{name}</td>
                <td>{price}</td>
                <td>{description}</td>
                <td>{merchant_email}</td>
            </tr>
        """
        
    html_content = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>Warehouse Wares</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; }}
            table {{ border-collapse: collapse; width: 100%; margin-top: 20px; }}
            th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
            th {{ background-color: #f2f2f2; }}
            form {{ margin-bottom: 20px; }}
            input {{ padding: 6px; margin-right: 10px; }}
            button {{ padding: 6px 12px; }}
        </style>
    </head>
    <body>
        <h1>Warehouse Inventory</h1>
        <form method="get" action="/wares">
            <label>Min Price: <input type="number" step="any" name="minPrice" value="{minPrice if minPrice is not None else ''}"></label>
            <label>Max Price: <input type="number" step="any" name="maxPrice" value="{maxPrice if maxPrice is not None else ''}"></label>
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
