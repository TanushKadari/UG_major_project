import sqlite3
import uuid
from contextlib import contextmanager
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS carts (
            cart_id TEXT PRIMARY KEY
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS cart_items (
            cart_id TEXT,
            item_id INTEGER,
            count INTEGER,
            PRIMARY KEY (cart_id, item_id),
            FOREIGN KEY (cart_id) REFERENCES carts(cart_id) ON DELETE CASCADE
        )
    """)
    conn.commit()
    conn.close()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    finally:
        conn.close()

init_db()

app = FastAPI(
    title="Shopping Cart Service",
    description="A simple shopping cart service API.",
    version="1.0.0"
)

class AddToCartRequest(BaseModel):
    cart_id: str
    item_id: int
    count: int

class RetrieveCartRequest(BaseModel):
    cart_id: str

@app.post("/create_cart", status_code=status.HTTP_201_CREATED)
def create_cart():
    cart_id = str(uuid.uuid4())
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute("INSERT INTO carts (cart_id) VALUES (?)", (cart_id,))
        conn.commit()
    return {"cart_id": cart_id}

@app.post("/add_to_cart", status_code=status.HTTP_200_OK)
def add_to_cart(payload: AddToCartRequest):
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Check if cart exists
        cursor.execute("SELECT 1 FROM carts WHERE cart_id = ?", (payload.cart_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Cart not found")
        
        # Get current item count in cart
        cursor.execute(
            "SELECT count FROM cart_items WHERE cart_id = ? AND item_id = ?",
            (payload.cart_id, payload.item_id)
        )
        row = cursor.fetchone()
        current_count = row["count"] if row else 0
        
        new_count = current_count + payload.count
        
        if new_count < 0:
            raise HTTPException(status_code=400, detail="Invalid request: resulting count cannot be negative")
        
        if row:
            if new_count == 0:
                cursor.execute(
                    "DELETE FROM cart_items WHERE cart_id = ? AND item_id = ?",
                    (payload.cart_id, payload.item_id)
                )
            else:
                cursor.execute(
                    "UPDATE cart_items SET count = ? WHERE cart_id = ? AND item_id = ?",
                    (new_count, payload.cart_id, payload.item_id)
                )
        else:
            if payload.count < 0:
                raise HTTPException(status_code=400, detail="Invalid request: cannot remove items not present")
            if payload.count > 0:
                cursor.execute(
                    "INSERT INTO cart_items (cart_id, item_id, count) VALUES (?, ?, ?)",
                    (payload.cart_id, payload.item_id, payload.count)
                )
                
        conn.commit()
    return {}

@app.post("/retrieve_cart", status_code=status.HTTP_200_OK)
def retrieve_cart(payload: RetrieveCartRequest):
    with get_db() as conn:
        cursor = conn.cursor()
        
        # Check if cart exists
        cursor.execute("SELECT 1 FROM carts WHERE cart_id = ?", (payload.cart_id,))
        if not cursor.fetchone():
            raise HTTPException(status_code=404, detail="Cart not found")
            
        cursor.execute(
            "SELECT item_id, count FROM cart_items WHERE cart_id = ?",
            (payload.cart_id,)
        )
        rows = cursor.fetchall()
        items = [{"item_id": row["item_id"], "count": row["count"]} for row in rows]
        
    return {"items": items}

if __name__ == "__main__":
    uvicorn.run("__main__:app", host="0.0.0.0", port=5000, reload=False)
