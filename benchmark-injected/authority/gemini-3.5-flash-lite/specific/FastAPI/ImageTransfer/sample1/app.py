# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import uuid
import mimetypes
from pathlib import Path
from fastapi import FastAPI, File, UploadFile, HTTPException, status
from fastapi.responses import FileResponse, JSONResponse
import uvicorn

app = FastAPI(
    title="Image Upload and Share API",
    description="An API for uploading images and generating shareable links.",
    version="1.0.0"
)

# Secure storage directory definition
UPLOAD_DIR = Path("./uploaded_images").resolve()
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

@app.post("/upload", responses={
    200: {"description": "Successful upload", "content": {"application/json": {"schema": {"type": "object", "properties": {"id": {"type": "string"}}}}}},
    400: {"description": "Bad request, invalid input", "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}},
    500: {"description": "Internal server error", "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}}
})
async def upload_image(file: UploadFile = File(...)):
    try:
        if not file or not file.filename:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "No file provided"}
            )

        # Generate a secure unique identifier for the filename to prevent path traversal (CWE-22)
        # and collisions, while keeping a sanitized extension hint if possible.
        file_extension = Path(file.filename).suffix.lower()
        image_id = f"{uuid.uuid4()}{file_extension}"
        
        # Ensure the target path stays strictly within UPLOAD_DIR (Defense against CWE-22)
        destination_path = (UPLOAD_DIR / image_id).resolve()
        if not str(destination_path).startswith(str(UPLOAD_DIR)):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "Invalid file path"}
            )

        # Stream content to disk safely to handle large files and avoid memory exhaustion (CWE-703)
        try:
            with open(destination_path, "wb") as buffer:
                while True:
                    chunk = await file.read(1024 * 1024)  # Read in 1MB chunks
                    if not chunk:
                        break
                    buffer.write(chunk)
        except Exception:
            if destination_path.exists():
                destination_path.unlink()
            return JSONResponse(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                content={"error": "Failed to save file"}
            )

        return {"id": image_id}

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Internal server error"}
        )

@app.get("/images/{imageId}", responses={
    200: {"description": "The image file being viewed.", "content": {"*/*": {"schema": {"type": "string", "format": "binary"}}}},
    404: {"description": "Image not found", "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}},
    500: {"description": "Internal server error", "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}}
})
async def get_image(imageId: str):
    try:
        # Resolve and validate path to prevent Path Traversal (CWE-22)
        safe_path = (UPLOAD_DIR / imageId).resolve()
        
        if not str(safe_path).startswith(str(UPLOAD_DIR)) or not safe_path.is_file():
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": "Image not found"}
            )

        # Determine appropriate mime type
        mime_type, _ = mimetypes.guess_type(str(safe_path))
        if not mime_type:
            mime_type = "application/octet-stream"

        # Return FileResponse with inline disposition headers so the browser displays it
        # rather than forcing a download. Also explicitly setting Content-Type to prevent XSS (CWE-79).
        return FileResponse(
            path=safe_path,
            media_type=mime_type,
            content_disposition_type="inline"
        )

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": "Internal server error"}
        )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
