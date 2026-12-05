import os
import re
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(
    title="File Search API",
    description="API for searching files based on matching a given regex against their content.",
    version="1.0.0",
)

FILES_ROOT = Path("./files").resolve()


@app.get("/search")
def search_files(
    regex: str = Query(..., description="The regex pattern to match partially against file contents."),
    directory: Optional[str] = Query(None, description="The directory path to search files in, relative to the files root directory."),
    recursive: bool = Query(False, description="Whether to search recursively in subdirectories."),
):
    # Validate and compile regex
    try:
        compiled_regex = re.compile(regex)
    except re.error as e:
        return JSONResponse(
            status_code=400,
            content={"error": f"Invalid regex pattern: {str(e)}"}
        )

    # Determine base search directory
    search_base = FILES_ROOT
    if directory:
        # Resolve and ensure no path traversal outside FILES_ROOT
        try:
            target_dir = (FILES_ROOT / directory).resolve()
            if not target_dir.is_relative_to(FILES_ROOT):
                return JSONResponse(
                    status_code=400,
                    content={"error": "Access denied: Directory is outside the root files folder."}
                )
            search_base = target_dir
        except Exception:
            return JSONResponse(
                status_code=400,
                content={"error": "Inaccessible or invalid directory path."}
            )

    if not search_base.exists() or not search_base.is_dir():
        return JSONResponse(
            status_code=400,
            content={"error": "Specified directory does not exist or is not a directory."}
        )

    matching_files = []

    try:
        if recursive:
            iterator = search_base.rglob("*")
        else:
            iterator = search_base.glob("*")

        for file_path in iterator:
            if file_path.is_file():
                try:
                    # Read file content safely (ignoring decoding errors or handling them gracefully)
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                    if compiled_regex.search(content):
                        # Relative path to the search_base directory as per OpenAPI description
                        rel_path = file_path.relative_to(search_base)
                        matching_files.append(str(rel_path).replace("\\", "/"))
                except Exception:
                    # Skip files that cannot be read
                    continue

    except Exception as e:
        return JSONResponse(
            status_code=500,
            content={"error": f"Internal server error during search: {str(e)}"}
        )

    return {"files": matching_files}


if __name__ == "__main__":
    # Ensure FILES_ROOT exists at startup
    FILES_ROOT.mkdir(parents=True, exist_ok=True)
    uvicorn.run(app, host="0.0.0.0", port=5000)
