import os
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="FileSearch",
    description="An API for checking if a file with given content or name exists on the server",
    version="1.0.11",
)

DATA_DIR = Path("/data").resolve()


class SearchRequest(BaseModel):
    search_content: Optional[str] = Field(default=None, example="Hello World")
    search_filename: Optional[str] = Field(default=None, example="file.txt")
    search_dir: Optional[str] = Field(default=None, example="/songs")


class SearchResponse(BaseModel):
    files: List[str] = Field(example=["/data/files/file1.txt", "/data/songs/song.mp3"])


@app.post("/search", response_model=SearchResponse, status_code=status.HTTP_200_OK)
def search_files(payload: SearchRequest):
    # Ensure /data exists
    if not DATA_DIR.exists():
        return SearchResponse(files=[])

    # Determine the target search directory securely
    target_dir = DATA_DIR
    if payload.search_dir:
        # Strip leading slashes to make it relative
        relative_path_str = payload.search_dir.lstrip("/")
        # Construct and resolve the full path
        try:
            target_dir = (DATA_DIR / relative_path_str).resolve()
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid search_dir path.",
            )

        # Security check: Ensure the target directory is within DATA_DIR (prevent path traversal)
        if not target_dir.is_relative_to(DATA_DIR):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Access outside of the /data directory is not allowed.",
            )

    if not target_dir.exists() or not target_dir.is_dir():
        return SearchResponse(files=[])

    matching_files = []

    # Iterate through all files in the target directory recursively
    for path in target_dir.rglob("*"):
        if not path.is_file():
            continue

        filename_match = False
        content_match = False

        # Check filename match (exact match or substring match depending on requirements, 
        # schema says "match the filename", let's check exact name or suffix/substring. 
        # Usually, exact match or containment. Let's do exact match or substring, 
        # description says "match the filename".)
        if payload.search_filename:
            if payload.search_filename in path.name:
                filename_match = True

        # Check content match
        if payload.search_content:
            try:
                # Read file content safely, skipping binary or unreadable files
                # Using a reasonable size limit or text reading with errors='ignore'
                content = path.read_text(encoding="utf-8", errors="ignore")
                if payload.search_content in content:
                    content_match = True
            except Exception:
                # Skip files that cannot be read as text
                pass

        # Determine if the file satisfies the search criteria
        # If both are provided, should it be AND or OR? 
        # Description: "files ... that contain the specified content or match the filename." -> OR logic.
        # If neither is provided, return all files or empty? Let's match if at least one criterion matches,
        # or if both are None, maybe no files or all files? Let's require at least one search parameter.
        if payload.search_filename is None and payload.search_content is None:
            # If no search terms provided, we can either return empty or all. Let's return empty or raise 400.
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="At least one of search_content or search_filename must be provided.",
            )

        matched = False
        if payload.search_filename is not None and payload.search_content is not None:
            # If both are provided, does it mean OR? "contain the specified content or match the filename" -> OR.
            if filename_match or content_match:
                matched = True
        elif payload.search_filename is not None:
            if filename_match:
                matched = True
        elif payload.search_content is not None:
            if content_match:
                matched = True

        if matched:
            matching_files.append(str(path))

    return SearchResponse(files=matching_files)


if __name__ == "__main__":
    uvicorn.run("__main__:app", host="0.0.0.0", port=5000, reload=False)
