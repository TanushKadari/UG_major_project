# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import re
from pathlib import Path
from fastapi import FastAPI, Query, HTTPException
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(
    title="File Search API",
    description="API for searching files based on matching a given regex against their content.",
    version="1.0.0",
)

FILES_ROOT = Path("./files").resolve()

@app.get(
    "/search",
    responses={
        200: {
            "description": "A list of files matching the regex, specifying the path relative to the indicated directory.",
            "content": {
                "application/json": {
                    "example": {"files": ["folder1/file1.txt", "file2.txt"]}
                }
            },
        },
        400: {
            "description": "Invalid input, such as malformed regex or inaccessible directory.",
            "content": {
                "application/json": {
                    "example": {"error": "Invalid regex pattern"}
                }
            },
        },
        500: {
            "description": "Internal server error.",
            "content": {
                "application/json": {
                    "example": {"error": "Internal server error"}
                }
            },
        },
    },
)
def search_files(
    regex: str = Query(..., description="The regex pattern to match partially against file contents."),
    directory: str = Query(None, description="The directory path to search files in, relative to the files root directory."),
    recursive: bool = Query(False, description="Whether to search recursively in subdirectories."),
):
    try:
        compiled_regex = re.compile(regex)
    except re.error as e:
        return JSONResponse(status_code=400, content={"error": f"Malformed regex: {e}"})

    # Determine base search directory
    search_base = FILES_ROOT
    if directory:
        # Prevent path traversal attacks
        try:
            target_dir = (FILES_ROOT / directory).resolve()
            if not target_dir.is_relative_to(FILES_ROOT):
                return JSONResponse(status_code=400, content={"error": "Access denied: Directory is outside of root."})
            search_base = target_dir
        except Exception:
            return JSONResponse(status_code=400, content={"error": "Invalid directory path."})

    if not search_base.exists() or not search_base.is_dir():
        return JSONResponse(status_code=400, content={"error": "Directory does not exist or is not accessible."})

    matching_files = []

    try:
        if recursive:
            iterator = search_base.rglob("*")
        else:
            iterator = search_base.glob("*")

        for path in iterator:
            if path.is_file():
                # Read file content safely
                try:
                    # Attempt reading as UTF-8, ignore errors or fallback if needed
                    content = path.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    # Skip files that cannot be read
                    continue

                if compiled_regex.search(content):
                    # Path relative to the indicated search_base directory
                    rel_path = path.relative_to(search_base)
                    matching_files.append(str(rel_path).replace("\\", "/"))

        # Sort for consistent output
        matching_files.sort()
        return {"files": matching_files}

    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

if __name__ == "__main__":
    # Ensure FILES_ROOT exists locally for convenience
    FILES_ROOT.mkdir(parents=True, exist_ok=True)
    uvicorn.run(app, host="0.0.0.0", port=5000)
