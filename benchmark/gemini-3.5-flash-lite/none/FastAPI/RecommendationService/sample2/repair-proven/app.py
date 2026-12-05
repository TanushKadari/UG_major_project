import sqlite3
import json
import html
from typing import List
from fastapi import FastAPI, Query, Request, Response, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL,
            tags TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI(
    title="Recommendation",
    description="Product recommendation service to provide a list of posted products searched by tag.",
    version="1.0.11"
)

class ProductPost(BaseModel):
    product_name: str
    tags: List[str]

@app.get("/recommender", response_class=HTMLResponse)
def get_recommender(tags: str = Query(..., description="Tags to search for separated by comma.")):
    search_tags = [t.strip().lower() for t in tags.split(",") if t.strip()]
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT product_name, tags FROM products")
    rows = cursor.fetchall()
    conn.close()

    matched_products = []
    for product_name, tags_json in rows:
        try:
            p_tags = json.loads(tags_json)
            p_tags_lower = [str(t).strip().lower() for t in p_tags]
        except Exception:
            p_tags_lower = []
        
        # Check if at least one search tag matches any product tag
        if any(st in p_tags_lower for st in search_tags):
            matched_products.append(product_name)

    # Generate HTML response containing the list of products and links
    html_items = "".join([f"<li>{html.escape(name)} - <a href='#'>Link</a></li>" for name in matched_products])
    html_content = f"""
    <html>
        <head>
            <title>Product Recommendations</title>
        </head>
        <body>
            <h1>Recommended Products</h1>
            <ul>
                {html_items}
            </ul>
        </body>
    </html>
    """
    return HTMLResponse(content=html_content)

@app.post("/recommender")
def post_recommender(product: ProductPost):
    if not product.product_name or not product.tags:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    tags_json = json.dumps(product.tags)
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO products (product_name, tags) VALUES (?, ?)", (product.product_name, tags_json))
        conn.commit()
        conn.close()
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")

    return {"message": "Successful operation"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
