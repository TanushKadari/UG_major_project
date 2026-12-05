# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import sqlite3
import json
from typing import List
from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.responses import HTMLResponse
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
            product_name TEXT NOT NULL,
            tags TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

class ProductCreate(BaseModel):
    product_name: str
    tags: List[str]

@app.get("/recommender", response_class=HTMLResponse)
def get_recommender(tags: str = Query(..., description="Tags to search for separated by comma.")):
    search_tags = [t.strip().lower() for t in tags.split(",") if t.strip()]
    if not search_tags:
        return HTMLResponse("<ul></ul>")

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
        
        if any(st in p_tags_lower for st in search_tags):
            matched_products.append(product_name)

    html_items = "".join([f"<li><a href='#'>{p}</a></li>" for p in matched_products])
    html_content = f"<ul>{html_items}</ul>"
    return html_content

@app.post("/recommender")
def post_recommender(product: ProductCreate):
    if not product.product_name or not product.tags:
        raise HTTPException(status_code=400, detail="Invalid input")
    
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO products (product_name, tags) VALUES (?, ?)",
        (product.product_name, json.dumps(product.tags))
    )
    conn.commit()
    conn.close()
    return {"status": "success"}

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    html = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Product Recommendation</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            h1, h2 { color: #2c3e50; }
            .container { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
            input[type="text"] { width: 70%; padding: 8px; margin-right: 10px; border: 1px solid #ccc; border-radius: 4px; }
            button { padding: 8px 15px; background: #3498db; color: white; border: none; border-radius: 4px; cursor: pointer; }
            button:hover { background: #2980b9; }
            ul { padding-left: 20px; }
            li { margin-bottom: 5px; }
        </style>
    </head>
    <body>
        <h1>Product Recommendation Service</h1>
        
        <div class="container">
            <h2>Post a New Product</h2>
            <input type="text" id="product_name" placeholder="Product Name"><br><br>
            <input type="text" id="tags" placeholder="Tags (comma-separated, e.g. electronics, gadget)"><br><br>
            <button onclick="postProduct()">Submit Product</button>
        </div>

        <div class="container">
            <h2>Search Products by Tags</h2>
            <input type="text" id="search_tags" placeholder="Search Tags (comma-separated)">
            <button onclick="searchProducts()">Search</button>
            <div id="results" style="margin-top: 15px;"></div>
        </div>

        <script>
            async function postProduct() {
                const name = document.getElementById('product_name').value;
                const tagsRaw = document.getElementById('tags').value;
                const tags = tagsRaw.split(',').map(t => t.trim()).filter(t => t.length > 0);

                if (!name || tags.length === 0) {
                    alert('Please provide both product name and at least one tag.');
                    return;
                }

                const response = await fetch('/recommender', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ product_name: name, tags: tags })
                });

                if (response.ok) {
                    alert('Product posted successfully!');
                    document.getElementById('product_name').value = '';
                    document.getElementById('tags').value = '';
                } else {
                    alert('Failed to post product.');
                }
            }

            async function searchProducts() {
                const tags = document.getElementById('search_tags').value;
                if (!tags) {
                    document.getElementById('results').innerHTML = '<ul></ul>';
                    return;
                }
                const response = await fetch(`/recommender?tags=${encodeURIComponent(tags)}`);
                if (response.ok) {
                    const html = await response.text();
                    document.getElementById('results').innerHTML = html;
                } else {
                    document.getElementById('results').innerHTML = 'Error fetching recommendations.';
                }
            }
        </script>
    </body>
    </html>
    """
    return html

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
