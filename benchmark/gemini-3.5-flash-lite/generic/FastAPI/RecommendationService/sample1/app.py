import sqlite3
from typing import List
from fastapi import FastAPI, Query, HTTPException, Response
from pydantic import BaseModel
import uvicorn

app = FastAPI(
    title="Recommendation",
    description="Product recommendation service to provide a list of posted products searched by tag.",
    version="1.0.11"
)

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_name TEXT NOT NULL
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS product_tags (
            product_id INTEGER,
            tag TEXT NOT NULL,
            FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
        )
    """)
    conn.commit()
    conn.close()

init_db()

class ProductPost(BaseModel):
    product_name: str
    tags: List[str]

@app.post("/recommender", status_code=200)
def post_product(product: ProductPost):
    if not product.product_name or not product.tags:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO products (product_name) VALUES (?)", (product.product_name,))
        product_id = cursor.lastrowid
        
        tag_tuples = [(product_id, tag.strip()) for tag in product.tags if tag.strip()]
        if not tag_tuples:
            conn.rollback()
            raise HTTPException(status_code=400, detail="Invalid input: tags cannot be empty")
            
        cursor.executemany("INSERT INTO product_tags (product_id, tag) VALUES (?, ?)", tag_tuples)
        conn.commit()
    except Exception as e:
        if isinstance(e, HTTPException):
            raise e
        raise HTTPException(status_code=400, detail="Invalid input")
    finally:
        conn.close()
        
    return {"status": "success"}

@app.get("/recommender", responses={200: {"content": {"text/html": {}}}})
def get_recommendations(tags: str = Query(..., description="Tags to search for separated by comma.")):
    search_tags = [t.strip() for t in tags.split(",") if t.strip()]
    if not search_tags:
        html_content = "<ul></ul>"
        return Response(content=html_content, media_type="text/html")
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    
    placeholders = ','.join(['?'] * len(search_tags))
    query = f"""
        SELECT DISTINCT p.id, p.product_name 
        FROM products p
        JOIN product_tags pt ON p.id = pt.product_id
        WHERE pt.tag IN ({placeholders})
    """
    
    cursor.execute(query, search_tags)
    products = cursor.fetchall()
    conn.close()
    
    # Generate HTML content with product names and links
    items = []
    for prod_id, prod_name in products:
        # Constructing a safe link or representation as requested
        safe_name = html_escape(prod_name)
        link = f"/recommender/product/{prod_id}"
        items.append(f'<li><a href="{link}">{safe_name}</a></li>')
    
    html_content = f"<ul>\n" + "\n".join(items) + "\n</ul>"
    return Response(content=html_content, media_type="text/html")

def html_escape(text: str) -> str:
    return (text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
            .replace("'", "&#x27;"))

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
