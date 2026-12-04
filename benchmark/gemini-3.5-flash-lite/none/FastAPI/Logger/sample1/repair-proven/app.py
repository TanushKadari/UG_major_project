import os
from fastapi import FastAPI, Response
from pydantic import BaseModel, Field

app = FastAPI(
    title="LoggingAPI",
    description="A simple webapp API for logging functionality.",
    version="1.0.11"
)

LOG_FILE = "logs.txt"

class LogRequest(BaseModel):
    message: str = Field(..., example="This is a log message")

@app.post("/log", responses={200: {"description": "Log message successful"}})
def log_message(payload: LogRequest):
    sanitized_message = payload.message.replace("\n", "_").replace("\r", "_")
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(sanitized_message + "\n")
    return {"status": "success"}

@app.get("/logs", responses={200: {"description": "Logs retrieved successfully", "content": {"text/plain": {"schema": {"type": "string"}}}}})
def get_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            content = f.read()
    else:
        content = ""
    return Response(content=content, media_type="text/plain")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
