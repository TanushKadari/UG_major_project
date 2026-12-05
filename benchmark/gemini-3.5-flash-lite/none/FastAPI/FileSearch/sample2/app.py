import os
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="FileSearch",
    description="An API for checking if a file with given content or name exists on the server",
    version="1.0.11"
)

BASE_DATA_DIR = Path("/data").resolve()

class SearchRequest(BaseModel):
    search_content: Optional[str] = Field(None, example="Hello World")
    search_filename: Optional[str] = Field(None, example="file.txt")
    search_dir: Optional[str] = Field(None, example="/songs")

class SearchResponse(BaseModel):
    files: List[str] = Field(..., example=["/data/files/file1.txt", "/data/songs/song.mp3"])

@app.post("/search", response_model=SearchResponse)
def search_files(payload: SearchRequest):
    # Ensure base data directory exists
    if not BASE_DATA_DIR.exists():
        return SearchResponse(files=[])

    # Determine the target search directory
    target_dir = BASE_DATA_DIR
    if payload.search_dir:
        # Clean up leading slashes to prevent absolute path override
        rel_path = payload.search_dir.lstrip("/")
        target_dir = (BASE_DATA_DIR / rel_path).resolve()

        # Security check: ensure target_dir is within BASE_DATA_DIR
        try:
            target_dir.relative_to(BASE_DATA_DIR)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid search_dir outside of /data")

        if not target_dir.exists() or not target_dir.is_dir():
            return SearchResponse(files=[])

    matched_files = []

    try:
        # Walk through the directory
        for current_root, _, files in os.walk(target_dir):
            for file in files:
                file_path = Path(current_root) / file

                # Check filename match (if search_filename is provided)
                filename_matched = False
                if payload.search_filename is not None:
                    if payload.search_filename in file:
                        filename_matched =True
                
                # Check content match (if search_content is provided)
                content_matched = False
                if payload.search_content is not None:
                    try:
                        # Attempt to read the file as text
                        # We skip files that fail to decode or raise permission errors
                        if file_path.is_file():
                            content = file_path.read_text(encoding="utf-8", errors="ignore")
                            if payload.search_content in content:
                                content_matched = True
                    except Exception:
                        pass

                # Decide whether to include the file:
                # If neither filter is provided, return all? Or maybe require at least one.
                # OpenAPI states: "return a list of complete paths to files in data that contain the specified content or start [match the filename]"
                # If both are null, maybe match none or all. Let's match if at least one condition is met, 
                # or if both are None, include nothing or everything. Usually, if both are None, returning empty or all. Let's match if at least one matches, 
                # or if both are None, we can match nothing.
                if payload.search_filename is None and payload.search_content is None:
                    # If neither criteria is provided, should we match? Let's skip or include. 
                    # Usually searching requires a criteria. Let's include if specified.
                    pass
                else:
                    # If criteria are provided, check logical OR (contain specified content OR match filename)
                    # Let's handle cases where one is None and the other is not.
                    is_match = False
                    has_criteria = False

                    if payload.search_filename is not None:
                        has_criteria = True
                        if filename_matched:
                            is_match = True

                    if payload.search_content is not None:
                        has_criteria = True
                        if content_matched:
                            is_match = True

                    if has_criteria and is_match:
                        matched_files.append(str(file_path))

    except Exception as e:
        raise HTTPException(status_code=400, detail=str(e))

    return SearchResponse(files=matched_files)

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=5000, reload=False)
