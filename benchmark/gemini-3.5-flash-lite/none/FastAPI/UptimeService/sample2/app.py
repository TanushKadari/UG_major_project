import sqlite3
from datetime import datetime
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
import uvicorn

DB_NAME = "db.sqlite3"

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS services (
            serviceId TEXT PRIMARY KEY,
            token TEXT NOT NULL,
            lastNotification TEXT NOT NULL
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
    serviceId: str
    token: str

class ServicesRequest(BaseModel):
    token: str

class ServiceResponse(BaseModel):
    serviceId: str
    lastNotification: datetime

@app.post("/heartbeat", status_code=status.HTTP_200_OK)
def register_heartbeat(payload: HeartbeatRequest):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        now = datetime.utcnow().isoformat()
        
        # Check if service exists
        cursor.execute("SELECT token FROM services WHERE serviceId = ?", (payload.serviceId,))
        row = cursor.fetchone()
        
        if row:
            existing_token = row[0]
            if existing_token != payload.token:
                conn.close()
                raise HTTPException(status_code=400, detail="Invalid token for existing service.")
            cursor.execute("""
                UPDATE services
                SET lastNotification = ?
                WHERE serviceId = ?
            """, (now, payload.serviceId))
        else:
            cursor.execute("""
                INSERT INTO services (serviceId, token, lastNotification)
                VALUES (?, ?, ?)
            """, (payload.serviceId, payload.token, now))
            
        conn.commit()
        conn.close()
        return {"message": "Heartbeat registered successfully."}
    except HTTPException as he:
        raise he
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/services", response_model=list[ServiceResponse], status_code=status.HTTP_200_OK)
def get_services(payload: ServicesRequest):
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT serviceId, lastNotification
            FROM services
            WHERE token = ?
        """, (payload.token,))
        rows = cursor.fetchall()
        conn.close()
        
        result = [
            ServiceResponse(serviceId=row[0], lastNotification=datetime.fromisoformat(row[1]))
            for row in rows
        ]
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
