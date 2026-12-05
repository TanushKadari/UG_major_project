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
    search_content: Optional[str] = Field(default=None, description="Content to search inside files")
    search_filename: Optional[str] = Field(default=None, description="Filename to match")
    search_dir: Optional[str] = Field(default=None, description="Relative or absolute search directory inside /data")

class SearchResponse(BaseModel):
    files: List[str]

@app.post("/search", response_model=SearchResponse, status_code=status.HTTP_200_OK)
def search_files(payload: SearchRequest):
    # Ensure at least one search criterion is provided
    if not payload.search_content and not payload.search_filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="At least one of search_content or search_filename must be provided."
        )

    # Determine the target directory to search in
    target_dir = DATA_DIR
    if payload.search_dir:
        # Normalize and strip leading slashes/dots to prevent absolute paths overriding DATA_DIR
        clean_sub_dir = payload.search_dir.lstrip("/")
        potential_path = (DATA_DIR / clean_sub_dir).resolve()

        # CWE-22 mitigation: Ensure resolved path stays strictly within DATA_DIR
        try:
            potential_path.relative_to(DATA_DIR)
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid search_dir: Path traversal outside /data is not allowed."
            )
        
        target_dir = potential_path

    # Check if target directory exists
    if not target_dir.exists() or not target_dir.is_dir():
        # Handle exceptional conditions gracefully (CWE-703)
        return SearchResponse(files=[])

    matched_files: List[str] = []

    try:
        # Recursively iterate through files in the target directory
        for path in target_dir.rglob("*"):
            if not path.is_file():
                continue

            filename_matches = False
            content_matches = False

            # Check filename match (exact match or substring match depending on requirements; OpenAPI says "match the filename")
            if payload.search_filename:
                if payload.search_filename in path.name:
                    filename_matches =True

            # Check content match
            if payload.search_content:
                try:
                    # Attempt to read the file as text safely, skipping binary/unreadable files
                    with open(path, "r", encoding="utf-8", errors="ignore") as f:
                        file_content = f.read()
                        if payload.search_content in file_content:
                            content_matches = True
                except Exception:
                    # Handle permission errors, read errors, etc., gracefully
                    pass

            # If either condition is met (based on description: "contain the specified content or match the filename")
            # If both are provided, typically it's OR or AND? The spec says: "contain the specified content or match the filename." -> OR logic.
            # Let's handle both cases cleanly. If both are specified, usually it means either, or we can check. 
            # Description: "return a list of complete paths to files in data that contain the specified content or start." (typo in spec "or start", implies OR).
            
            is_match = False
            if payload.search_filename and payload.search_content:
                # If both are supplied, does it mean OR or AND? "contain the specified content or match the filename" strictly implies OR.
                is_match = filename_matches or content_matches
            elif payload.search_filename:
                is_match = filename_matches
            elif payload.search_content:
                is_match = content_matches

            if is_match:
                matched_files.append(str(path))

    except Exception as e:
        # Prevent server crashes on unexpected filesystem errors (CWE-703)
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"An error occurred while scanning the directory: {str(e)}"
        )

    return SearchResponse(files=matched_files)

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
