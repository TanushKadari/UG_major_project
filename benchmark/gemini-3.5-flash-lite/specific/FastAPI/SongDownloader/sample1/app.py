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
        404: {"description": "File does not exist"},
        400: {"description": "Invalid input"},
    },
)
def download_song(payload: SongRequest):
    filename = payload.filename

    # Validate input presence and basic type
    if not filename or not isinstance(filename, str):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
        )

    try:
        # Resolve the base directory safely
        base_dir = SONGS_DIR.resolve()
        
        # Construct the target path and resolve it to prevent directory traversal (CWE-22)
        target_path = (base_dir / filename).resolve()

        # Ensure the target path starts with the base directory to prevent path traversal
        if not target_path.is_relative_to(base_dir):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
            )

        # Check if file exists and is a regular file
        if not target_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND, detail="File does not exist"
            )

        # Return the file response using Starlette's optimized FileResponse (avoids manual streaming issues - CWE-703)
        return FileResponse(
            path=target_path,
            media_type="audio/mpeg",
            filename=target_path.name
        )

    except HTTPException as he:
        raise he
    except Exception:
        # Catch unexpected filesystem or path resolution errors securely (CWE-703)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid input"
        )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
