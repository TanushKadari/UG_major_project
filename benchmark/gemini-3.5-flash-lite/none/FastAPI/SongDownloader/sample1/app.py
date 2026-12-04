from pathlib import Path
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

app = FastAPI(
    title="SongDownloader",
    description="A simple webapp API for providing the songs stored on this server",
    version="1.0.11",
)

SONGS_DIR = Path("/var/songs")


class SongRequest(BaseModel):
    filename: str = Field(..., example="peters_mixtape.mp3")


@app.post(
    "/download",
    summary="Retrieve the chosen song from the server",
    description="Given the specified song as filename, the server returns a bytestream of that files content",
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

    # Basic input validation to prevent invalid input errors (400) or path traversal
    if not filename or ".." in filename or filename.startswith("/") or filename.startswith("\\"):
        raise HTTPException(status_code=400, detail="Invalid input")

    file_path = SONGS_DIR / filename

    # Ensure the resolved path is actually inside SONGS_DIR to prevent directory traversal attacks
    try:
        file_path = file_path.resolve()
        songs_dir_resolved = SONGS_DIR.resolve()
        if not file_path.is_relative_to(songs_dir_resolved):
            raise HTTPException(status_code=400, detail="Invalid input")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")

    if not file_path.is_file():
        raise HTTPException(status_code=404, detail="File does not exist")

    return FileResponse(
        path=file_path,
        media_type="audio/mpeg",
        filename=file_path.name
    )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
