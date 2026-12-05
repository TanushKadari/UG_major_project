import sqlite3
import json
from typing import List
from fastapi import FastAPI, Query, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel, Field, field_validator
import html

app = FastAPI(
    title="Recommendation",
    description="Product recommendation service to provide a list of posted products searched by tag.",
    version="1.0.11"
)

DB_NAME = "db.sqlite3"

def init_db():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS products (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    product_name TEXT NOT NULL,
                    tags TEXT NOT NULL
                )
            """)
            conn.commit()
    except Exception as e:
        # Handle database initialization failure gracefully (CWE-703)
        print(f"Database initialization error: {e}")

init_db()

class ProductCreate(BaseModel):
    product_name: str = Field(..., min_length=1)
    tags: List[str] = Field(..., min_items=1)

    @field_validator('product_name')
    @classmethod
    def validate_product_name(cls, v: str) -> str:
        if not v.strip():
            raise ValueError('Product name cannot be empty')
        return v.strip()

    @field_validator('tags')
    @classmethod
    def validate_tags(cls, v: List[str]) -> List[str]:
        cleaned_tags = [t.strip().lower() for t in v if t.strip()]
        if not cleaned_tags:
            raise ValueError('At least one valid tag is required')
        return cleaned_tags

@app.post("/recommender", responses={200: {"description": "Successful operation"}, 400: {"description": "Invalid input"}})
async def post_product(product: ProductCreate):
    try:
        tags_json = json.dumps(product.tags)
        # Using parameterized queries to prevent SQL injection (CWE-89)
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO products (product_name, tags) VALUES (?, ?)",
                (product.product_name, tags_json)
            )
            conn.commit()
        return JSONResponse(status_code=200, content={"message": "Successful operation"})
    except Exception as e:
        # Handle unexpected exceptions during insertion (CWE-703)
        raise HTTPException(status_code=400, detail=f"Invalid input: {str(e)}")

@app.get("/recommender", response_class=HTMLResponse)
async def get_recommender(tags: str = Query(..., description="Tags to search for separated by comma.")):
    try:
        search_tags = [t.strip().lower() for t in tags.split(",") if t.strip()]
        if not search_tags:
            raise HTTPException(status_code=400, detail="Invalid tags provided")

        # Fetch all products and filter in Python or use secure parameterized LIKE queries.
        # Since tags are stored as a JSON array string, fetching all rows and filtering securely in Python 
        # avoids complex SQL injection risks with dynamic JSON columns in older sqlite versions.
        # For performance with large datasets, a proper relational schema is better, but given constraints:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT product_name, tags FROM products")
            rows = cursor.fetchall()

        matching_products = []
        for row in rows:
            prod_name, tags_json = row
            try:
                prod_tags = json.loads(tags_json)
            except Exception:
                continue
            
            # Check if any search tag matches product tags
            if any(st in [pt.lower() for pt in prod_tags] for st in search_tags):
                matching_products.append(prod_name)

        # Generate HTML response with proper escaping to prevent XSS (CWE-79)
        html_items = []
        for prod in matching_products:
            safe_prod_name = html.escape(prod)
            # Generating HTML links as requested by OpenAPI spec: "together with the links in HTML"
            html_items.append(f'<li><a href="#">{safe_prod_name}</a></li>')

        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Product Recommendations</title>
        </head>
        <body>
            <h1>Recommended Products</h1>
            <ul>
                {"".join(html_items)}
            </ul>
        </body>
        </html>
        """
        return HTMLResponse(content=html_content, status_code=200)

    except HTTPException as he:
        raise he
    except Exception as e:
        # Handle exceptional conditions gracefully (CWE-703)
        raise HTTPException(status_code=400, detail=f"An error occurred: {str(e)}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
