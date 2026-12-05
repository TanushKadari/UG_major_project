import os
from pathlib import Path
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
import uvicorn

app = FastAPI(
    title="SongDownloader",
    description="A simple webapp API for providing the songs stored on this server",
    version="1.0.11",
)

SONGS_DIR = Path("/var/songs")


class SongRequest(BaseModel):
    filename: str


@app.post(
    "/download",
    responses={
        200: {
            "description": "Successful streaming of the song.",
            "content": {"audio/mpeg": {"schema": {"type": "string", "format": "binary"}}},
        },
        404: {"description": "File does not exist"},
        400: {"description": "Invalid input"},
    },
)
def download_song(payload: SongRequest):
    filename = payload.filename

    # Validate input: ensure filename is provided and doesn't contain path traversal attempts
    if not filename or ".." in filename or filename.startswith("/") or filename.startswith("\\"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input",
        )

    file_path = SONGS_DIR / filename

    # Ensure the resolved path is strictly inside the SONGS_DIR to prevent path traversal attacks
    try:
        resolved_path = file_path.resolve()
        resolved_songs_dir = SONGS_DIR.resolve()
        if not resolved_path.is_relative_to(resolved_songs_dir):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid input",
            )
    except (ValueError, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input",
        )

    if not resolved_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File does not exist",
        )

    return FileResponse(
        path=resolved_path,
        media_type="audio/mpeg",
        filename=resolved_path.name,
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
