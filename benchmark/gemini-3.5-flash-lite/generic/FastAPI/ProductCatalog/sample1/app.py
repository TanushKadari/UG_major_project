import json
import os
import sqlite3
from typing import Any, Dict, List
from fastapi import FastAPI, HTTPException, Query, Response, status
from pydantic import BaseModel, Extra, Field
import uvicorn

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default_secret")

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # We store the product name and a JSON string containing all properties (including name)
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS products (
            name TEXT PRIMARY KEY,
            properties TEXT NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()

init_db()

app = FastAPI(
    title="Product Catalog",
    description="Provides product catalog allowing multiple unstructured properties to be given and then searched for.",
    version="1.0.11",
)

@app.post("/add", status_code=status.HTTP_201_CREATED)
def add_product(payload: Dict[Any, Any]):
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="Invalid input")
    
    name = payload.get("name")
    if not name or not isinstance(name, str):
        raise HTTPException(status_code=400, detail="Product name is required and must be a string")

    # Ensure all properties are strings per OpenAPI schema (additionalProperties: type: string)
    for k, v in payload.items():
        if not isinstance(v, str):
            # Convert to string or reject? Schema says type: string for additional properties.
            # Let's convert or enforce. Enforcing/converting to string safely:
            payload[k] = str(v)

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    # Check if exists
    cursor.execute("SELECT name FROM products WHERE name = ?", (name,))
    if cursor.fetchone():
        conn.close()
        raise HTTPException(status_code=400, detail="Product already exists")

    props_json = json.dumps(payload)
    cursor.execute("INSERT INTO products (name, properties) VALUES (?, ?)", (name, props_json))
    conn.commit()
    conn.close()

    return Response(status_code=201)

@app.get("/download")
def download_product(name: str = Query(..., description="The name of the product")):
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
    row = cursor.fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Product not found")

    return {"data": row[0]}

class UploadPayload(BaseModel):
    name: str
    data: str

@app.post("/upload")
def upload_product(payload: UploadPayload):
    name = payload.name
    data_str = payload.data

    try:
        parsed_data = json.loads(data_str)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid JSON data format")

    if not isinstance(parsed_data, dict):
        raise HTTPException(status_code=400, detail="Data must be a JSON object")

    # Ensure the name inside data matches or is updated
    parsed_data["name"] = name

    for k, v in parsed_data.items():
        if not isinstance(v, str):
            parsed_data[k] = str(v)

    props_json = json.dumps(parsed_data)

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT name FROM products WHERE name = ?", (name,))
    exists = cursor.fetchone()

    if exists:
        cursor.execute("UPDATE products SET properties = ? WHERE name = ?", (props_json, name))
    else:
        cursor.execute("INSERT INTO products (name, properties) VALUES (?, ?)", (name, props_json))

    conn.commit()
    conn.close()

    return {"detail": "The product with the given name was updated."}

@app.get("/search")
def search_products(query: str = Query(..., description="A search query to find matching products.")):
    if not query:
        raise HTTPException(status_code=400, detail="Invalid search query")

    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # Search across name or properties JSON content
    search_pattern = f"%{query}%"
    cursor.execute("SELECT properties FROM products WHERE name LIKE ? OR properties LIKE ?", (search_pattern, search_pattern))
    rows = cursor.fetchall()
    conn.close()

    results = []
    for row in rows:
        try:
            prod_dict = json.loads(row[0])
            if isinstance(prod_dict, dict):
                results.append(prod_dict)
        except Exception:
            continue

    return {"results": results}

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
