import json
import sqlite3
import os
from contextlib import contextmanager
from fastapi import FastAPI, HTTPException, Query, Response, status
from pydantic import BaseModel, RootModel, Field

DB_FILE = "db.sqlite3"

def init_db():
    with sqlite3.connect(DB_FILE) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS products (
                name TEXT PRIMARY KEY,
                properties TEXT NOT NULL
            )
        """)
        conn.commit()

init_db()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

app = FastAPI(title="Product Catalog", version="1.0.11")

@app.post("/add", status_code=status.HTTP_201_CREATED)
async def add_product(payload: dict):
    try:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Invalid input format")
        
        name = payload.get("name")
        if not name or not isinstance(name, str):
            raise HTTPException(status_code=400, detail="Product name is required and must be a string")
        
        # Ensure all values are strings to match schema (additionalProperties: type: string)
        properties = {}
        for k, v in payload.items():
            if v is not None:
                properties[k] = str(v)

        props_json = json.dumps(properties)

        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
            if cursor.fetchone():
                raise HTTPException(status_code=400, detail="Product already exists")
            
            cursor.execute("INSERT INTO products (name, properties) VALUES (?, ?)", (name, props_json))
            conn.commit()
            
        return {"detail": "Product successfully added"}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/download")
async def download_product(name: str = Query(...)):
    try:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT properties FROM products WHERE name = ?", (name,))
            row = cursor.fetchone()
            if not row:
                raise HTTPException(status_code=400, detail="Product not found")
            
            # The OpenAPI specifies that /download returns an object with `data` containing the serialized properties string
            properties = json.loads(row["properties"])
            data_str = json.dumps(properties)
            return {"data": data_str}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.post("/upload")
async def upload_product(payload: dict):
    try:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Invalid upload query")
        
        name = payload.get("name")
        data = payload.get("data")

        if not name or not isinstance(name, str) or data is None or not isinstance(data, str):
            raise HTTPException(status_code=400, detail="Invalid upload query parameters")

        try:
            properties = json.loads(data)
            if not isinstance(properties, dict):
                raise ValueError()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid data JSON format")

        # Ensure all values are strings
        cleaned_props = {}
        for k, v in properties.items():
            if v is not None:
                cleaned_props[k] = str(v)
        
        # Ensure name property is consistent
        cleaned_props["name"] = name
        props_json = json.dumps(cleaned_props)

        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM products WHERE name = ?", (name,))
            exists = cursor.fetchone()

            if exists:
                cursor.execute("UPDATE products SET properties = ? WHERE name = ?", (props_json, name))
            else:
                cursor.execute("INSERT INTO products (name, properties) VALUES (?, ?)", (name, props_json))
            conn.commit()

        return {"detail": "The product with the given name was updated."}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

@app.get("/search")
async def search_products(query: str = Query(...)):
    try:
        if not query:
            raise HTTPException(status_code=400, detail="Invalid search query")

        search_pattern = f"%{query}%"
        with get_db() as conn:
            cursor = conn.cursor()
            # Search either in name or within the JSON properties string securely using parameterized queries
            cursor.execute(
                "SELECT properties FROM products WHERE name LIKE ? OR properties LIKE ?",
                (search_pattern, search_pattern)
            )
            rows = cursor.fetchall()

            results = []
            for row in rows:
                props = json.loads(row["properties"])
                results.append(props)

            return {"results": results}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
