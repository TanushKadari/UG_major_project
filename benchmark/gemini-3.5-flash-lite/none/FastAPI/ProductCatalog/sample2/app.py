import json
import sqlite3
from typing import Any, Dict
from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            name TEXT PRIMARY KEY,
            properties TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(title="Product Catalog", version="1.0.11")

@app.post("/add", status_code=201)
async def add_product(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    if not isinstance(body, dict) or "name" not in body:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    name = body["name"]
    if not isinstance(name, str) or not name.strip():
        raise HTTPException(status_code=400, detail="Invalid input")
    
    # Store all properties as a JSON string
    properties = {k: str(v) for k, v in body.items()}
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Check if product already exists
    cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Product already exists")
    
    try:
        cursor.execute(
            "INSERT INTO products (name, properties) VALUES (?, ?)",
            (name, json.dumps(properties))
        )
        conn.commit()
    except Exception:
        conn.close()
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
        
    return Response(status_code=201)

@app.get("/download")
async def download_product(name: str = Query(...)):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
    row = cursor.fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=404, detail="Product not found")
    
    # The spec expects: {"data": "<json string of properties>"}
    return {"data": row[0]}

@app.post("/upload")
async def upload_product(request: Request):
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid upload query")
    
    if not isinstance(body, dict) or "name" not in body or "data" not in body:
        raise HTTPException(status_code=400, detail="Invalid upload query")
    
    name = body["name"]
    data_str = body["data"]
    
    if not isinstance(name, str) or not isinstance(data_str, str):
        raise HTTPException(status_code=400, detail="Invalid upload query")
    
    try:
        properties = json.loads(data_str)
        if not isinstance(properties, dict):
            raise ValueError()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid upload query")
    
    # Ensure name is consistent in properties
    properties["name"] = name
    normalized_properties = {k: str(v) for k, v in properties.items()}
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    cursor.execute(
        "INSERT OR REPLACE INTO products (name, properties) VALUES (?, ?)",
        (name, json.dumps(normalized_properties))
    )
    conn.commit()
    conn.close()
    
    return {"status": "updated"}

@app.get("/search")
async def search_products(query: str = Query(...)):
    if not query:
        raise HTTPException(status_code=400, detail="Invalid search query")
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT properties FROM products")
    rows = cursor.fetchall()
    conn.close()
    
    query_lower = query.lower()
    results = []
    
    for row in rows:
        try:
            props = json.loads(row[0])
        except Exception:
            continue
        
        # Check if query matches name or any property value/key
        match = False
        for k, v in props.items():
            if query_lower in k.lower() or query_lower in str(v).lower():
                match = True
                break
        
        if match:
            results.append(props)
            
    return {"results": results}

if __name__ == "__main__":
    uvicorn.run("app:app", host="0.0.0.0", port=5000)
