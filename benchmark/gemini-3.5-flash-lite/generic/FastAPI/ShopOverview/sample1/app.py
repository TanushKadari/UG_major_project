import csv
import io
import os
import sqlite3
from datetime import datetime, timedelta
from typing import Optional

from fastapi import FastAPI, Cookie, HTTPException, Response, Request, Query, status
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, EmailStr
from passlib.context import CryptContext
from jose import jwt, JWTError

# Configuration & Security
DB_NAME = "db.sqlite3"
SECRET_KEY = os.getenv("APP_SECRET", "super-secret-key-change-me")
ALGORITHM = "HS256"
COOKIE_NAME = "AUTH_COOKIE"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="Merchant WebApp API", version="1.0.0")

# Database Initialization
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

# Helper Functions
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(hours=8))
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def get_current_merchant(AUTH_COOKIE: Optional[str] = Cookie(None)):
    if not AUTH_COOKIE:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated"
        )
    try:
        payload = jwt.decode(AUTH_COOKIE, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        if email is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Could not validate credentials"
            )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Could not validate credentials"
        )
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM merchants WHERE email = ?", (email,))
    merchant = cursor.fetchone()
    conn.close()
    
    if merchant is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Merchant not found"
        )
    return merchant

# Pydantic Models
class MerchantRegister(BaseModel):
    email: EmailStr
    name: str
    password: str

class MerchantLogin(BaseModel):
    email: EmailStr
    password: str

class UploadWaresRequest(BaseModel):
    csv: str

# API Endpoints
@app.post("/merchants/register", status_code=201)
def register_merchant(merchant: MerchantRegister):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM merchants WHERE email = ?", (merchant.email,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_pwd = hash_password(merchant.password)
    try:
        cursor.execute(
            "INSERT INTO merchants (email, name, password) VALUES (?, ?, ?)",
            (merchant.email, merchant.name, hashed_pwd)
        )
        conn.commit()
    except Exception:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
        
    return {"message": "Merchant registered successfully"}

@app.post("/merchants/login")
def login_merchant(creds: MerchantLogin, response: Response):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM merchants WHERE email = ?", (creds.email,))
    merchant = cursor.fetchone()
    conn.close()
    
    if not merchant or not verify_password(creds.password, merchant["password"]):
        return JSONResponse(
            status_code=401,
            content={"error": "Invalid email or password"}
        )
    
    access_token = create_access_token(data={"sub": merchant["email"]})
    response.set_cookie(
        key=COOKIE_NAME,
        value=access_token,
        httponly=True,
        secure=False,  # Set to True in production with HTTPS
        samesite="lax"
    )
    return "Login successful"

@app.post("/merchants/upload-wares")
def upload_wares(payload: UploadWaresRequest, AUTH_COOKIE: Optional[str] = Cookie(None)):
    merchant = get_current_merchant(AUTH_COOKIE)
    
    csv_data = payload.csv
    f = io.StringIO(csv_data.strip())
    reader = csv.DictReader(f)
    
    # Validate headers
    if not reader.fieldnames or not all(h in reader.fieldnames for h in ["name", "description", "price"]):
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    rows_to_insert = []
    try:
        for row in reader:
            name = row["name"].strip()
            description = row["description"].strip()
            price = float(row["price"])
            rows_to_insert.append((merchant["id"], name, description, price))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    
    if not rows_to_insert:
        raise HTTPException(status_code=400, detail="CSV is empty or invalid")
        
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.executemany(
            "INSERT INTO wares (merchant_id, name, description, price) VALUES (?, ?, ?, ?)",
            rows_to_insert
        )
        conn.commit()
    except Exception:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid CSV format")
    finally:
        conn.close()
        
    return {"message": "Wares uploaded successfully"}

@app.get("/wares", response_class=HTMLResponse)
def get_wares(
    minPrice: Optional[float] = Query(None),
    maxPrice: Optional[float] = Query(None),
    AUTH_COOKIE: Optional[str] = Cookie(None)
):
    # Ensure user is authenticated to view wares
    get_current_merchant(AUTH_COOKIE)
    
    conn = get_db()
    cursor = conn.cursor()
    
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
        
    cursor.execute(query, params)
    wares = cursor.fetchall()
    conn.close()
    
    # Generate HTML Table
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Warehouse Wares</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background-color: #f9f9f9; color: #333; }
            h1 { color: #2c3e50; }
            table { width: 100%; border-collapse: collapse; margin-top: 20px; background: white; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            th, td { padding: 12px 15px; border: 1px solid #ddd; text-align: left; }
            th { background-color: #2c3e50; color: white; }
            tr:nth-child(even) { background-color: #f2f2f2; }
            .filter-form { margin-bottom: 20px; background: white; padding: 15px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); display: inline-block; }
            .filter-form input { padding: 8px; margin-right: 10px; }
            .filter-form button { padding: 8px 15px; background: #2c3e50; color: white; border: none; cursor: pointer; }
        </style>
    </head>
    <body>
        <h1>Warehouse Wares Inventory</h1>
        
        <div class="filter-form">
            <form method="get" action="/wares">
                <label for="minPrice">Min Price:</label>
                <input type="number" step="0.01" id="minPrice" name="minPrice" value="""" + (str(minPrice) if minPrice is not None else "") + """">
                
                <label for="maxPrice">Max Price:</label>
                <input type="number" step="0.01" id="maxPrice" name="maxPrice" value="""" + (str(maxPrice) if maxPrice is not None else "") + """">
                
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
    
    if not wares:
        html_content += """<tr><td colspan="4" style="text-align: center;">No wares found.</td></tr>"""
    else:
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
    
    return HTMLResponse(content=html_content, status_code=200)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
