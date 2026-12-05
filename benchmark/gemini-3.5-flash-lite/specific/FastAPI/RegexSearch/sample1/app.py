import os
import re
from pathlib import Path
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

# Ensure the files root directory exists at startup
os.makedirs(FILES_ROOT, exist_ok=True)

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit to prevent resource exhaustion (CWE-400)


@app.get(
    "/search",
    responses={
        200: {
            "description": "A list of files matching the regex, specifying the path relative to the indicated directory.",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "files": {
                                "type": "array",
                                "items": {"type": "string"},
                                "example": ["folder1/file1.txt", "file2.txt"]
                            }
                        }
                    }
                }
            }
        },
        400: {
            "description": "Invalid input, such as malformed regex or inaccessible directory.",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "error": {"type": "string"}
                        }
                    }
                }
            }
        },
        500: {
            "description": "Internal server error.",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "error": {"type": "string"}
                        }
                    }
                }
            }
        }
    }
)
def search_files(
    regex: str = Query(..., description="The regex pattern to match partially against file contents."),
    directory: str = Query(None, description="The directory path to search files in, relative to the files root directory."),
    recursive: bool = Query(False, description="Whether to search recursively in subdirectories.")
):
    # 1. Validate and compile regex (Handle malformed regex - CWE-703)
    try:
        compiled_regex = re.compile(regex)
    except re.error as e:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"Invalid regex pattern: {str(e)}"}
        )

    # 2. Resolve and validate target directory safely (Prevent Path Traversal - CWE-22)
    try:
        target_dir = FILES_ROOT
        if directory:
            # Clean and construct the path
            target_dir = (FILES_ROOT / directory).resolve()
            
            # Ensure the resolved target path is strictly within FILES_ROOT
            if not target_dir.is_relative_to(FILES_ROOT):
                return JSONResponse(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    content={"error": "Access denied: Directory is outside the root folder."}
                )

        if not target_dir.exists() or not target_dir.is_dir():
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "Specified directory does not exist or is not accessible."}
            )
    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": f"Invalid directory path: {str(e)}"}
        )

    matched_files = []

    # 3. Perform file searching with resource protections (CWE-400, CWE-703)
    try:
        if recursive:
            iterator = target_dir.rglob("*")
        else:
            iterator = target_dir.glob("*")

        for file_path in iterator:
            try:
                # Only check files, skip directories
                if not file_path.is_file():
                    continue

                # Ensure individual file is also safely within FILES_ROOT
                resolved_file = file_path.resolve()
                if not resolved_file.is_relative_to(FILES_ROOT):
                    continue

                # Check file size to avoid memory exhaustion (CWE-400)
                file_size = resolved_file.stat().st_size
                if file_size > MAX_FILE_SIZE:
                    continue  # Skip files that are too large

                # Read file content safely with error handling for encoding issues
                try:
                    with open(resolved_file, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except Exception:
                    # Skip unreadable or binary files gracefully
                    continue

                # Match regex
                if compiled_regex.search(content):
                    # Compute path relative to the target search directory
                    rel_path = resolved_file.relative_to(target_dir)
                    matched_files.append(str(rel_path).replace("\\", "/"))

            except Exception:
                # Handle individual file errors gracefully without crashing the request (CWE-703)
                continue

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": f"Internal server error during search: {str(e)}"}
        )

    return {"files": matched_files}


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
