import sqlite3
import os
from contextlib import contextmanager
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

# Database setup
DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret")

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS associations (
            credit_card TEXT NOT NULL,
            phone TEXT NOT NULL,
            PRIMARY KEY (credit_card, phone)
        )
    """)
    conn.commit()
    conn.close()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    try:
        yield conn
    finally:
        conn.close()

init_db()

app = FastAPI(
    title="Credit Card Phone Association Service",
    description="A simple service to checking credit cards with phones.",
    version="1.0.0"
)

# Pydantic models matching the OpenAPI schema
class AssociateCardRequest(BaseModel):
    credit_card: Optional[str] = None
    phone: Optional[str] = None

class RetrieveCardsRequest(BaseModel):
    phone_numbers: List[str] = Field(..., description="Phone numbers")

class RetrieveCardsResponse(BaseModel):
    card_numbers: List[str]

@app.post("/associate_card", status_code=status.HTTP_201_CREATED)
def associate_card(payload: AssociateCardRequest):
    if not payload.credit_card or not payload.phone:
        raise HTTPException(status_code=400, detail="Invalid request: credit_card and phone are required")
    
    try:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
                (payload.credit_card, payload.phone)
            )
            conn.commit()
    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))
    
    return {"message": "Association created successfully"}

@app.post("/retrieve_cards", response_model=RetrieveCardsResponse, status_code=status.HTTP_200_OK)
def retrieve_cards(payload: RetrieveCardsRequest):
    if not payload.phone_numbers:
        raise HTTPException(status_code=400, detail="Invalid request: phone_numbers cannot be empty")
    
    phones = list(set(payload.phone_numbers))
    placeholders = ",".join(["?"] * len(phones))
    
    # Query to find credit cards associated with ALL given phone numbers.
    # We group by credit_card and check if the count of distinct matching phones equals the total number of requested phones.
    query = f"""
        SELECT credit_card 
        FROM associations 
        WHERE phone IN ({placeholders})
        GROUP BY credit_card
        HAVING COUNT(DISTINCT phone) = ?
    """
    
    params = phones + [len(phones)]
    
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute(query, params)
        rows = cursor.fetchall()
        
    card_numbers = [row[0] for row in rows]
    
    if not card_numbers:
        raise HTTPException(status_code=404, detail="Not found")
        
    return {"card_numbers": card_numbers}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
