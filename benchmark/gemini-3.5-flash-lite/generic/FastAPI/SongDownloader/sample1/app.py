import os
from pathlib import Path
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="SongDownloader",
    description="A simple webapp API for providing the songs stored on this server",
    version="1.0.11",
)

# Define the directory where songs are stored securely
SONGS_DIR = Path("/var/songs")


class SongRequest(BaseModel):
    filename: str = Field(..., example="peters_mixtape.mp3")


@app.post(
    "/download",
    responses={
        200: {
            "description": "Successful streaming of the song.",
            "content": {"audio/mpeg": {"schema": {"type": "string", "format": "binary"}}},
        },
        400: {"description": "Invalid input"},
        404: {"description": "File does not exist"},
    },
)
def download_song(song_request: SongRequest):
    filename = song_request.filename

    # Basic input validation to check for empty or whitespace-only filenames
    if not filename or not filename.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
        )

    # Prevent directory traversal attacks by resolving paths strictly inside SONGS_DIR
    try:
        # Resolve the absolute path of the requested file
        target_path = (SONGS_DIR / filename).resolve()
        songs_dir_resolved = SONGS_DIR.resolve()

        # Ensure that the target path starts with the songs directory path
        if not target_path.is_relative_to(songs_dir_resolved):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
            )
    except (ValueError, RuntimeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
        )

    # Check if file exists and is a file (not a directory)
    if not target_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="File does not exist"
        )

    # FileResponse handles chunked transfer / file streaming efficiently without requiring explicit streaming generators
    return FileResponse(
        path=target_path,
        media_type="audio/mpeg",
        filename=target_path.name,
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
