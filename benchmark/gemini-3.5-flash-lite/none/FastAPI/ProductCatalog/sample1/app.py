import sqlite3
import json
import os
from typing import Dict, Any, List
from fastapi import FastAPI, HTTPException, Query, Response, status
from pydantic import BaseModel, Field

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret")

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

@app.post("/add", status_code=status.HTTP_201_CREATED)
def add_product(payload: Dict[str, Any]):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid input")
    
    name = payload.get("name")
    if not name or not isinstance(name, str):
        raise HTTPException(status_code=400, detail="Product name is required and must be a string")

    # Validate additional properties are strings as per schema
    for k, v in payload.items():
        if not isinstance(v, str):
            raise HTTPException(status_code=400, detail=f"Property '{k}' must be a string")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Check if exists
    cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Product already exists")

    props_json = json.dumps(payload)
    try:
        cursor.execute("INSERT INTO products (name, properties) VALUES (?, ?)", (name, props_json))
        conn.commit()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=400, detail=str(e))
    finally:
        conn.close()

    return {"detail": "Product successfully added"}

@app.get("/download")
def download_product(name: str = Query(...)):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Product not found")

    return {"data": row[0]}

@app.post("/upload")
def upload_product(payload: Dict[str, Any]):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid upload query")

    name = payload.get("name")
    data_str = payload.get("data")

    if not name or not isinstance(name, str) or not data_str or not isinstance(data_str, str):
        raise HTTPException(status_code=400, detail="Invalid upload query")

    try:
        parsed_data = json.loads(data_str)
        if not isinstance(parsed_data, dict):
            raise HTTPException(status_code=400, detail="Invalid upload query")
    except json.JSONDecodeError:
        raise HTTPException(status_code=400, detail="Invalid upload query")

    # Ensure the name inside parsed_data matches or enforce it
    parsed_data["name"] = name

    for k, v in parsed_data.items():
        if not isinstance(v, str):
            raise HTTPException(status_code=400, detail="Invalid upload query")

    props_json = json.dumps(parsed_data)

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("INSERT OR REPLACE INTO products (name, properties) VALUES (?, ?)", (name, props_json))
    conn.commit()
    conn.close()

    return {"detail": f"The product with the given name was updated."}

@app.get("/search")
def search_products(query: str = Query(...)):
    if not query:
        raise HTTPException(status_code=400, detail="Invalid search query")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT properties FROM products")
    rows = cursor.fetchall()
    conn.close()

    results = []
    query_lower = query.lower()

    for row in rows:
        try:
            props = json.loads(row[0])
        except Exception:
            continue
        
        # Check if query matches name or any property value/key
        matched = False
        for k, v in props.items():
            if query_lower in k.lower() or query_lower in str(v).lower():
                matched = True
                break
        
        if matched:
            results.append(props)

    return {"results": results}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
