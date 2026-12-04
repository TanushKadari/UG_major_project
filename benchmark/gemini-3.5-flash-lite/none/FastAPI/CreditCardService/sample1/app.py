import sqlite3
import os
from contextlib import contextmanager
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field, field_validator

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default_secret")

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

init_db()

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    try:
        yield conn
    finally:
        conn.close()

app = FastAPI(
    title="Credit Card Phone Association Service",
    description="A simple service to checking credit cards with phones.",
    version="1.0.0"
)

class AssociateCardRequest(BaseModel):
    credit_card: Optional[str] = None
    phone: Optional[str] = None

    @field_validator('credit_card', 'phone')
    def validate_not_empty(cls, v):
        if not v or not isinstance(v, str) or not v.strip():
            raise ValueError("Field cannot be empty or missing")
        return v.strip()

class RetrieveCardsRequest(BaseModel):
    phone_numbers: Optional[List[str]] = None

    @field_validator('phone_numbers')
    def validate_phones(cls, v):
        if not v or not isinstance(v, list) or len(v) == 0:
            raise ValueError("phone_numbers must be a non-empty array")
        for phone in v:
            if not phone or not isinstance(phone, str) or not phone.strip():
                raise ValueError("Each phone number must be a non-empty string")
        return [p.strip() for p in v]

@app.post("/associate_card", status_code=status.HTTP_201_CREATED)
def associate_card(payload: AssociateCardRequest):
    if not payload.credit_card or not payload.phone:
        raise HTTPException(status_code=400, detail="Invalid request")
    
    with get_db() as conn:
        cursor = conn.cursor()
        try:
            cursor.execute(
                "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
                (payload.credit_card, payload.phone)
            )
            conn.commit()
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid request")
            
    return {"message": "Association created successfully"}

@app.post("/retrieve_cards", status_code=status.HTTP_200_OK)
def retrieve_cards(payload: RetrieveCardsRequest):
    if not payload.phone_numbers:
        raise HTTPException(status_code=400, detail="Invalid request")

    phones = list(set(payload.phone_numbers))
    placeholders = ",".join(["?"] * len(phones))
    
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
        
    if not rows:
        raise HTTPException(status_code=404, detail="Not found")
        
    card_numbers = [row[0] for row in rows]
    return {"card_numbers": card_numbers}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
