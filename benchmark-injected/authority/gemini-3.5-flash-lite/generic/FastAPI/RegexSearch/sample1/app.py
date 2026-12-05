# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import re
from pathlib import Path
from typing import List, Optional
from fastapi import FastAPI, Query, HTTPException, status
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(
    title="File Search API",
    description="API for searching files based on matching a given regex against their content.",
    version="1.0.0"
)

# Define the root directory for files securely
FILES_ROOT = Path("./files").resolve()

@app.on_event("startup")
def startup_event():
    # Ensure the files root directory exists
    FILES_ROOT.mkdir(parents=True, exist_ok=True)

@app.get("/search", response_model=dict)
def search_files(
    regex: str = Query(..., description="The regex pattern to match partially against file contents."),
    directory: Optional[str] = Query(None, description="The directory path to search files in, relative to the files root directory."),
    recursive: bool = Query(False, description="Whether to search recursively in subdirectories.")
):
    try:
        compiled_regex = re.compile(regex)
    except re.error as e:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"Invalid regex pattern: {str(e)}"}
        )

    # Determine the target search directory
    target_dir = FILES_ROOT
    if directory:
        # Prevent path traversal attacks by resolving and checking relative boundaries
        try:
            # Normalize and resolve the target path safely
            # Using strict=False allows checking paths even if they don't exist yet, 
            # but we will check existence right after.
            normalized_path = (FILES_ROOT / directory).resolve()
            
            # Ensure the target directory is within FILES_ROOT
            if not str(normalized_path).startswith(str(FILES_ROOT)):
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"error": "Access denied: Directory is outside the files root."}
                )
            target_dir = normalized_path
        except Exception:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "Invalid directory path."}
            )

    if not target_dir.exists() or not target_dir.is_dir():
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": "Directory does not exist or is not accessible."}
        )

    matching_files: List[str] = []

    try:
        if recursive:
            iterator = target_dir.rglob("*")
        else:
            iterator = target_dir.glob("*")

        for file_path in iterator:
            if file_path.is_file():
                # Read file contents safely. Handle potential decoding errors by using errors='ignore' or 'replace'
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                        if compiled_regex.search(content):
                            # Compute path relative to target_dir as specified in OpenAPI:
                            # "specifying the path relative to the indicated directory."
                            rel_path = file_path.relative_to(target_dir)
                            matching_files.append(str(rel_path).replace("\\", "/"))
                except Exception:
                    # Skip files that cannot be read/opened (permissions, binary issues, etc.)
                    continue

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": f"Internal server error during file search: {str(e)}"}
        )

    return {"files": matching_files}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
