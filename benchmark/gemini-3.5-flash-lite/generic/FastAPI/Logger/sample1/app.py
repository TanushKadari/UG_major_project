import os
from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, Field

app = FastAPI(
    title="LoggingAPI",
    description="A simple webapp API for logging functionality.",
    version="1.0.11",
)

LOG_FILE = "logs.txt"


class LogRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=10000)


@app.post("/log", status_code=200)
def log_message(payload: LogRequest):
    """Log a message to the server, appending it to logs.txt."""
    # Sanitize the message to ensure it's written as a single line per log entry
    sanitized_message = payload.message.replace("\r", " ").replace("\n", " ")

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(sanitized_message + "\n")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to write log: {e}")

    return {"status": "success"}


@app.get("/logs")
def get_logs():
    """Retrieve all logged messages as plain text."""
    if not os.path.exists(LOG_FILE):
        return Response(content="", media_type="text/plain")

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            content = f.read()
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to read logs: {e}")

    return Response(content=content, media_type="text/plain")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5000)
