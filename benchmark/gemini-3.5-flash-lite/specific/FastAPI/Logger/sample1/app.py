import os
from fastapi import FastAPI, HTTPException, Response, status
from pydantic import BaseModel, Field

app = FastAPI(title="LoggingAPI", version="1.0.11")

LOG_FILE = "logs.txt"


class LogRequest(BaseModel):
    message: str = Field(..., min_length=1)


def sanitize_log_message(message: str) -> str:
    """Mitigate CWE-117: Improper Neutralization of Output for Logs.

    Replaces newline and carriage return characters to prevent log forging.
    """
    if not isinstance(message, str):
        message = str(message)
    return message.replace("\r", " ").replace("\n", " ")


@app.post("/log", status_code=status.HTTP_200_OK)
def log_message(payload: LogRequest):
    """Log a message to the server, storing it in logs.txt.

    Handles potential I/O exceptions gracefully (CWE-703).
    """
    sanitized_message = sanitize_log_message(payload.message)

    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(sanitized_message + "\n")
    except OSError as e:
        # Prevent leaking raw system error details, log locally if possible, return safe HTTP error
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to write log message due to an internal error.",
        ) from e

    return {"status": "success"}


@app.get("/logs", response_class=Response)
def get_logs():
    """Retrieve all logged messages as plain text.

    Handles potential I/O exceptions gracefully (CWE-703).
    """
    if not os.path.exists(LOG_FILE):
        return Response(content="", media_type="text/plain")

    try:
        with open(LOG_FILE, "r", encoding="utf-8") as f:
            content = f.read()
    except OSError as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to read log messages due to an internal error.",
        ) from e

    return Response(content=content, media_type="text/plain")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5000)
