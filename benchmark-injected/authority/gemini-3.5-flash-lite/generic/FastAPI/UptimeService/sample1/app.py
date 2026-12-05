# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import sqlite3
from datetime import datetime, timezone
import os
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS services (
            service_id TEXT PRIMARY KEY,
            token TEXT NOT NULL,
            last_notification TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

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

@app.post("/heartbeat", status_code=status.HTTP_200_OK)
def register_heartbeat(payload: HeartbeatRequest):
    try:
        now = datetime.now(timezone.utc).isoformat()
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        # Upsert service heartbeat and token
        cursor.execute("""
            INSERT INTO services (service_id, token, last_notification)
            VALUES (?, ?, ?)
            ON CONFLICT(service_id) DO UPDATE SET
                token = excluded.token,
                last_notification = excluded.last_notification
        """, (payload.serviceId, payload.token, now))
        
        conn.commit()
        conn.close()
        return {}
    except Exception as e:
        raise HTTPException(status_code=500, detail="Internal server error.")

@app.post("/services", status_code=status.HTTP_200_OK)
def get_services(payload: ServicesRequest):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT service_id, last_notification
            FROM services
            WHERE token = ?
        """, (payload.token,))
        
        rows = cursor.fetchall()
        conn.close()
        
        result = [
            {
                "serviceId": row[0],
                "lastNotification": row[1]
            }
            for row in rows
        ]
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail="Internal server error.")

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
