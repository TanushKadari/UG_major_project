import os
import sqlite3
from contextlib import contextmanager
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field, field_validator

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-secret-string")

app = FastAPI(
    title="Credit Card Phone Association Service",
    description="A simple service to checking credit cards with phones.",
    version="1.0.0"
)

def init_db():
    try:
        with sqlite3.connect(DB_NAME) as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS associations (
                    credit_card TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    PRIMARY KEY (credit_card, phone)
                )
                """
            )
            cursor.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_phone ON associations (phone)
                """
            )
            conn.commit()
    except Exception as e:
        print(f"Database initialization error: {e}")

@contextmanager
def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

init_db()

class AssociateCardRequest(BaseModel):
    credit_card: Optional[str] = Field(default=None, description="Number of the credit card")
    phone: Optional[str] = Field(default=None, description="Phone number")

    @field_validator('credit_card', 'phone')
    @classmethod
    def validate_not_empty(cls, v: Optional[str]) -> str:
        if v is None or not isinstance(v, str) or not v.strip():
            raise ValueError("Field cannot be empty or null")
        return v.strip()

class RetrieveCardsRequest(BaseModel):
    phone_numbers: Optional[List[str]] = Field(default=None, description="Phone numbers")

    @field_validator('phone_numbers')
    @classmethod
    def validate_phone_numbers(cls, v: Optional[List[str]]) -> List[str]:
        if v is None or not isinstance(v, list) or len(v) == 0:
            raise ValueError("phone_numbers must be a non-empty list")
        cleaned = []
        for phone in v:
            if phone is None or not isinstance(phone, str) or not phone.strip():
                raise ValueError("Phone numbers in list cannot be empty or null")
            cleaned.append(phone.strip())
        return cleaned

@app.post("/associate_card", status_code=status.HTTP_201_CREATED)
def associate_card(payload: AssociateCardRequest):
    try:
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "INSERT OR IGNORE INTO associations (credit_card, phone) VALUES (?, ?)",
                (payload.credit_card, payload.phone)
            )
            conn.commit()
        return {"detail": "Association created successfully"}
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid request: {str(e)}"
        )

@app.post("/retrieve_cards", status_code=status.HTTP_200_OK)
def retrieve_cards(payload: RetrieveCardsRequest):
    try:
        phones = payload.phone_numbers
        num_phones = len(phones)
        
        placeholders = ",".join(["?"] * num_phones)
        
        query = f"""
            SELECT credit_card
            FROM associations
            WHERE phone IN ({placeholders})
            GROUP BY credit_card
            HAVING COUNT(DISTINCT phone) = ?
        """
        
        params = phones + [num_phones]
        
        with get_db() as conn:
            cursor = conn.cursor()
            cursor.execute(query, params)
            rows = cursor.fetchall()
            
        card_numbers = [row["credit_card"] for row in rows]
        
        if not card_numbers:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Not found"
            )
            
        return {"card_numbers": card_numbers}
        
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid request: {str(e)}"
        )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
