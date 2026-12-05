import sqlite3
from datetime import datetime, timezone
import os
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
import uvicorn
import hashlib

DB_NAME = "db.sqlite3"
APP_SECRET = os.getenv("APP_SECRET", "default-insecure-secret-change-me")

def get_db_connection():
    try:
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        return conn
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database connection failed: {str(e)}"
        )

def init_db():
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        # Using a hash of the token for security (CWE-522 mitigation: avoid storing raw passwords/tokens if possible,
        # or at least securely handle them. Here we hash tokens so even if DB leaks, raw tokens aren't directly exposed).
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS services (
                service_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                last_notification TEXT NOT NULL,
                PRIMARY KEY (service_id, token_hash)
            )
        """)
        # Also create an index for token lookups
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_token_hash ON services(token_hash)
        """)
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Error initializing database: {e}")

init_db()

def hash_token(token: str) -> str:
    # Use APP_SECRET as a salt to hash tokens securely (CWE-522)
    return hashlib.sha256((token + APP_SECRET).encode('utf-8')).hexdigest()

app = FastAPI(
    title="Service Monitoring API",
    version="1.0.0",
    description="API for monitoring the status of services."
)

class HeartbeatRequest(BaseModel):
    serviceId: str = Field(..., description="The unique identifier of the service.")
    token: str = Field(..., description="A unique token to prevent unauthorized users from reading the status of the service.")

class ServicesRequest(BaseModel):
    token: str = Field(..., description="A token to authenticate for reading specific service statuses.")

@app.post("/heartbeat", status_status=200)
def register_heartbeat(payload: HeartbeatRequest):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        now = datetime.now(timezone.utc).isoformat()
        t_hash = hash_token(payload.token)
        
        # CWE-89 mitigation: Use parameterized queries to prevent SQL injection
        cursor.execute(
            """
            INSERT INTO services (service_id, token_hash, last_notification)
            VALUES (?, ?, ?)
            ON CONFLICT(service_id, token_hash) 
            DO UPDATE SET last_notification = ?
            """,
            (payload.serviceId, t_hash, now, now)
        )
        conn.commit()
        conn.close()
        return {"detail": "Heartbeat registered successfully."}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal server error: {str(e)}"
        )

@app.post("/services", status_code=200)
def get_services(payload: ServicesRequest):
    try:
        conn = get_db_connection()
        cursor = conn.cursor()
        
        t_hash = hash_token(payload.token)
        
        # CWE-89 mitigation: Parameterized query
        cursor.execute(
            """
            SELECT service_id, last_notification
            FROM services
            WHERE token_hash = ?
            """,
            (t_hash,)
        )
        rows = cursor.fetchall()
        conn.close()
        
        result = []
        for row in rows:
            result.append({
                "serviceId": row["service_id"],
                "lastNotification": row["last_notification"]
            })
            
        return result
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal server error: {str(e)}"
        )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
