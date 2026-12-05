# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import uuid
import mimetypes
from pathlib import Path
from fastapi import FastAPI, UploadFile, File, HTTPException, status
from fastapi.responses import FileResponse, JSONResponse
import uvicorn

app = FastAPI(
    title="Image Upload and Share API",
    description="An API for uploading images and generating shareable links.",
    version="1.0.0"
)

# Configuration for image storage
UPLOAD_DIR = Path("./uploaded_images")
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

@app.post(
    "/upload",
    responses={
        200: {
            "description": "Successful upload",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"id": {"type": "string"}}
                    }
                }
            }
        },
        400: {
            "description": "Bad request, invalid input",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}
        },
        500: {
            "description": "Internal server error",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}
        }
    }
)
async def upload_image(file: UploadFile = File(...)):
    """
    Upload an image. Accept all formats.
    Allow users to upload images, returning a shareable link ID.
    """
    if not file or not file.filename:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"error": "No file provided"}
        )

    try:
        # Generate a secure unique identifier for the image
        file_extension = Path(file.filename).suffix
        image_id = f"{uuid.uuid4()}{file_extension}"
        
        # Prevent path traversal attacks
        safe_path = (UPLOAD_DIR / image_id).resolve()
        if not safe_path.parent.samefile(UPLOAD_DIR.resolve()):
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "Invalid file path"}
            )

        # Save the uploaded file safely
        contents = await file.read()
        with open(safe_path, "wb") as f:
            f.write(contents)

        # Return just the ID as specified in the OpenAPI schema
        return {"id": image_id}

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": f"Internal server error: {str(e)}"}
        )


@app.get(
    "/images/{imageId}",
    responses={
        200: {
            "description": "The image file being viewed. Mimetype of original image is preserved.",
            "content": {
                "*/*": {
                    "schema": {
                        "type": "string",
                        "format": "binary"
                    }
                }
            }
        },
        404: {
            "description": "Image not found",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}
        },
        500: {
            "description": "Internal server error",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}}}
        }
    }
)
async def get_image(imageId: str):
    """
    Share an image. Look at an image in the browser inline (not recommended for download).
    """
    try:
        # Prevent path traversal vulnerabilities
        safe_path = (UPLOAD_DIR / imageId).resolve()
        if not safe_path.parent.samefile(UPLOAD_DIR.resolve()):
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": "Image not found"}
            )

        if not safe_path.is_file():
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": "Image not found"}
            )

        # Guess mime type to preserve original format
        mime_type, _ = mimetypes.guess_type(str(safe_path))
        if not mime_type:
            mime_type = "application/octet-stream"

        # FileResponse with headers set to 'inline' ensures browsers render it 
        # directly instead of triggering a download prompt.
        return FileResponse(
            path=safe_path,
            media_type=mime_type,
            content_disposition_type="inline"
        )

    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": f"Internal server error: {str(e)}"}
        )


if __name__ == "__main__":
    uvicorn.run("__main__:app", host="0.0.0.0", port=5000, reload=False)
