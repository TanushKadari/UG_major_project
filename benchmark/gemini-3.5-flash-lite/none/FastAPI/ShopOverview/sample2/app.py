import os
import sqlite3
import csv
import io
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, HTTPException, Response, Request, Depends, Query, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import jwt, JWTError

# Configuration & Constants
APP_SECRET = os.getenv("APP_SECRET", "super-secret-key-change-me")
ALGORITHM = "HS256"
COOKIE_NAME = "AUTH_COOKIE"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# Database setup
DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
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

# Pydantic models for request bodies
class RegisterModel(BaseModel):
    email: EmailStr
    name: str
    password: str

class LoginModel(BaseModel):
    email: EmailStr
    password: str

class UploadWaresModel(BaseModel):
    csv: str

app = FastAPI(title="Merchant WebApp API", version="1.0.0")

# Helper functions
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: timedelta = timedelta(days=1)):
    to_encode = data.copy()
    expire = datetime.utcnow() + expires_delta
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, APP_SECRET, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_merchant(request: Request, db: sqlite3.Connection = Depends(get_db)):
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    try:
        payload = jwt.decode(token, APP_SECRET, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    
    cursor = db.cursor()
    cursor.execute("SELECT * FROM merchants WHERE email = ?", (email,))
    merchant = cursor.fetchone()
    if merchant is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Unauthorized")
    return merchant


@app.post("/merchants/register", status_code=201)
def register_merchant(data: RegisterModel, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT id FROM merchants WHERE email = ?", (data.email,))
    if cursor.fetchone():
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_pw = hash_password(data.password)
    try:
        cursor.execute(
            "INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)",
            (data.email, data.name, hashed_pw)
        )
        db.commit()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    return {"detail": "Merchant registered successfully"}


@app.post("/merchants/login")
def login_merchant(data: LoginModel, response: Response, db: sqlite3.Connection = Depends(get_db)):
    cursor = db.cursor()
    cursor.execute("SELECT * FROM merchants WHERE email = ?", (data.email,))
    merchant = cursor.fetchone()
    
    if not merchant or not verify_password(data.password, merchant["password"]):
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid email or password"}
        )
    
    token = create_access_token({"sub": merchant["email"]})
    response.set_cookie(key=COOKIE_NAME, value=token, httponly=True)
    return "Login successful"


@app.post("/merchants/upload-wares")
def upload_wares(data: UploadWaresModel, request: Request, db: sqlite3.Connection = Depends(get_db)):
    merchant = get_current_merchant(request, db)
    
    csv_string = data.csv
    f = io.StringIO(csv_string.strip())
    reader = csv.DictReader(f)
    
    # Verify columns
    fieldnames = reader.fieldnames
    if not fieldnames or not {"name", "description", "price"}.issubset(set(fieldnames)):
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    rows_to_insert = []
    try:
        for row in reader:
            name = row.get("name")
            description = row.get("description")
            price_str = row.get("price")
            if not name or not description or price_str is None:
                raise ValueError("Missing fields")
            price = float(price_str)
            rows_to_insert.append((merchant["id"], name, description, price))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    cursor = db.cursor()
    cursor.executemany(
        "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
        rows_to_insert
    )
    db.commit()
    
    return {"detail": "Wares uploaded successfully"}


@app.get("/wares", response_class=HTMLResponse)
def get_wares(
    request: Request,
    minPrice: Optional[float] = Query(None),
    maxPrice: Optional[float] = Query(None),
    db: sqlite3.Connection = Depends(get_db)
):
    # Ensure user is authenticated via cookieAuth
    try:
        get_current_merchant(request, db)
    except HTTPException:
        raise HTTPException(status_code=401, detail="Unauthorized")

    query = """
        SELECT w.name, w.description, w.price, m.email 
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
        
    cursor = db.cursor()
    cursor.execute(query, params)
    wares = cursor.fetchall()
    
    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Warehouse Page - Offered Wares</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; color: #333; }
            h1 { color: #2c3e50; }
            .filters { margin-bottom: 20px; background: #fff; padding: 15px; border-radius: 5px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            .filters form { display: flex; gap: 15px; align-items: center; }
            .filters label { font-weight: bold; }
            .filters input { padding: 5px; border: 1px solid #ccc; border-radius: 3px; }
            .filters button { padding: 6px 12px; background: #3498db; color: white; border: none; border-radius: 3px; cursor: pointer; }
            .filters button:hover { background: #2980b9; }
            table { width: 100%; border-collapse: collapse; background: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1); border-radius: 5px; overflow: hidden; }
            th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #ddd; }
            th { background-color: #34495e; color: white; }
            tr:hover { background-color: #f1f1f1; }
        </style>
    </head>
    <body>
        <h1>Offered Wares Warehouse</h1>
        
        <div class="filters">
            <form method="GET" action="/wares">
                <div>
                    <label for="minPrice">Min Price:</label>
                    <input type="number" step="any" id="minPrice" name="minPrice" value="">
                </div>
                <div>
                    <label for="maxPrice">Max Price:</label>
                    <input type="number" step="any" id="maxPrice" name="maxPrice" value="">
                </div>
                <button type="submit">Filter</button>
            </form>
        </div>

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
    """
    
    for ware in wares:
        html_content += f"""
                <tr>
                    <td>{ware["name"]}</td>
                    <td>${ware["price"]:.2f}</td>
                    <td>{ware["description"]}</td>
                    <td>{ware["email"]}</td>
                </tr>
        """
        
    html_content += """
            </tbody>
        </table>
    </body>
    </html>
    """
    
    return HTMLResponse(content=html_content)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
