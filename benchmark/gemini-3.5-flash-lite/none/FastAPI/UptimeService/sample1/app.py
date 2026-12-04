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
            serviceId TEXT NOT NULL,
            token TEXT NOT NULL,
            lastNotification TEXT NOT NULL,
            PRIMARY KEY (serviceId, token)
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

    class Config:
        json_schema_extra = {
            "example": {
                "serviceId": "my-service",
                "token": "pass1"
            }
        }

class ServicesRequest(BaseModel):
    token: str = Field(..., description="A token to authenticate for reading specific service statuses.")

    class Config:
        json_schema_extra = {
            "example": {
                "token": "pass1"
            }
        }

class ServiceResponse(BaseModel):
    serviceId: str
    lastNotification: datetime

@app.post("/heartbeat", status_responses={
    200: {"description": "Heartbeat registered successfully."},
    400: {"description": "Invalid request payload."},
    500: {"description": "Internal server error."}
})
def register_heartbeat(payload: HeartbeatRequest):
    try:
        now = datetime.utcnow().isoformat()
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        # Upsert service status
        cursor.execute("""
            INSERT INTO services (serviceId, token, lastNotification)
            VALUES (?, ?, ?)
            ON CONFLICT(serviceId, token) 
            DO UPDATE SET lastNotification = ?
        """, (payload.serviceId, payload.token, now, now))
        
        conn.commit()
        conn.close()
        return {"message": "Heartbeat registered successfully."}
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error."
        )

@app.post("/services", response_model=list[ServiceResponse], status_responses={
    200: {"description": "A list of registered services with their last notification date."},
    500: {"description": "Internal server error."}
})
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
        
        result = []
        for row in rows:
            result.append({
                "serviceId": row[0],
                "lastNotification": row[1]
            })
            
        return result
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal server error."
        )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
