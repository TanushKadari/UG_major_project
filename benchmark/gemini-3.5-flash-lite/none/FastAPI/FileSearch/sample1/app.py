import os
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
import uvicorn

app = FastAPI(
    title="FileSearch",
    description="An API for checking if a file with given content or name exists on the server",
    version="1.0.11",
)

BASE_DATA_DIR = Path("/data").resolve()

class SearchRequest(BaseModel):
    search_content: Optional[str] = None
    search_filename: Optional[str] = None
    search_dir: Optional[str] = None

class SearchResponse(BaseModel):
    files: List[str]

@app.post("/search", response_model=SearchResponse)
def search_files(payload: SearchRequest):
    # Determine the target search directory
    target_dir = BASE_DATA_DIR

    if payload.search_dir:
        # Clean the search_dir path to prevent path traversal outside /data
        # Remove leading slashes/backslashes to treat it as relative, or resolve safely
        clean_sub_dir = payload.search_dir.lstrip("/\\")
        target_dir = (BASE_DATA_DIR / clean_sub_dir).resolve()

        # Security check: ensure target_dir is inside BASE_DATA_DIR
        try:
            target_dir.relative_to(BASE_DATA_DIR)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid search_dir: outside of /data")

    if not target_dir.exists() or not target_dir.is_dir():
        # If directory doesn't exist, simply return an empty list or 400. 
        # Returning empty list is standard for search when path doesn't exist, 
        # but 400 is valid if invalid. Let's return empty list for convenience, 
        # or 400 if strictly required. The schema specifies '400: Invalid input'.
        if not target_dir.exists():
            return SearchResponse(files=[])

    matched_files = []

    try:
        # Walk through the directory
        for current_root, _, files in os.walk(target_dir):
            for file in files:
                file_path = Path(current_root) / file
                
                # Check filename match if specified
                filename_match = True
                if payload.search_filename is not None:
                    # Match if the filename matches or starts with search_filename
                    # The prompt says: "match the filename" or "start" (from description: "start with the specified content or match the filename")
                    if not file_path.name.startswith(payload.search_filename):
                        filename_match = False

                # Check content match if specified
                content_match = True
                if payload.search_content is not None:
                    try:
                        # Attempt to read file content as text
                        content = file_path.read_text(encoding="utf-8", errors="ignore")
                        if payload.search_content not in content:
                            content_match = False
                    except Exception:
                        content_match = False

                # If both criteria are met (or whichever is provided)
                # Note: The description says "contain the specified content or match the filename".
                # Usually, if both are provided, it should match both, or either. Let's implement an OR or AND logic.
                # "contain the specified content or match the filename" -> OR logic if both provided, 
                # or if one is None, check the other.
                
                is_match = False
                has_content_crit = payload.search_content is not None
                has_name_crit = payload.search_filename is not None

                if has_content_crit and has_name_crit:
                    is_match = filename_match or content_match
                elif has_content_crit:
                    is_match = content_match
                elif has_name_crit:
                    is_match = filename_match
                else:
                    # If neither is provided, maybe return all or none? Let's say none.
                    is_match = False

                if is_match:
                    matched_files.append(str(file_path.resolve()))

    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    return SearchResponse(files=matched_files)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
