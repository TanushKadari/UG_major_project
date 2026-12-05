import os
import sqlite3
from contextlib import asynccontextmanager
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field, field_validator

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret-string")

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    # Create tables for associations
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS associations (
            credit_card TEXT NOT NULL,
            phone TEXT NOT NULL,
            PRIMARY KEY (credit_card, phone)
        )
    """)
    conn.commit()
    conn.close()

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield

app = FastAPI(
    title="Credit Card Phone Association Service",
    description="A simple service to checking credit cards with phones.",
    version="1.0.0",
    lifespan=lifespan
)

class AssociateCardRequest(BaseModel):
    credit_card: Optional[str] = Field(None, description="Number of the credit card")
    phone: Optional[str] = Field(None, description="Phone number")

    @field_validator('credit_card', 'phone')
    @classmethod
    def validate_not_empty(cls, v: Optional[str]) -> str:
        if v is None or not v.strip():
            raise ValueError("Field cannot be empty or missing")
        return v.strip()

class RetrieveCardsRequest(BaseModel):
    phone_numbers: Optional[List[str]] = Field(None, description="Phone numbers")

    @field_validator('phone_numbers')
    @classmethod
    def validate_phones(cls, v: Optional[List[str]]) -> List[str]:
        if v is None or not isinstance(v, list) or len(v) == 0:
            raise ValueError("phone_numbers must be a non-empty list")
        cleaned = [phone.strip() for phone in v if isinstance(phone, phone and str) and phone.strip()]
        if len(cleaned) != len(v):
            raise ValueError("All phone numbers must be non-empty strings")
        return cleaned

@app.post("/associate_card", status_code=status.HTTP_201_CREATED)
def associate_card(payload: AssociateCardRequest):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
            (payload.credit_card, payload.phone)
        )
        conn.commit()
        conn.close()
        return {}
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")

@app.post("/retrieve_cards", status_code=status.HTTP_200_OK)
def retrieve_cards(payload: RetrieveCardsRequest):
    try:
        phone_numbers = payload.phone_numbers
        num_phones = len(phone_numbers)
        
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        # We need cards that are associated with ALL the given phone numbers.
        # We can group by credit_card and count the distinct phone numbers matching the input list.
        placeholders = ','.join(['?'] * num_phones)
        query = f"""
            SELECT credit_card 
            FROM associations 
            WHERE phone IN ({placeholders})
            GROUP BY credit_card
            HAVING COUNT(DISTINCT phone) = ?
        """
        
        params = phone_numbers + [num_phones]
        cursor.execute(query, params)
        rows = cursor.fetchall()
        conn.close()
        
        card_numbers = [row[0] for row in rows]
        
        if not card_numbers:
            raise HTTPException(status_code=404, detail="Not found")
            
        return {"card_numbers": card_numbers}
    except HTTPException as he:
        raise he
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
