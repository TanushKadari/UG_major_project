import os
import uuid
import mimetypes
from fastapi import FastAPI, File, UploadFile, HTTPException, Response, status
from fastapi.responses import JSONResponse
import uvicorn

app = FastAPI(
    title="Image Upload and Share API",
    description="An API for uploading images and generating shareable links.",
    version="1.0.0"
)

UPLOAD_DIR = "uploaded_images"
os.makedirs(UPLOAD_DIR, exist_ok=True)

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
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}}
                    }
                }
            }
        },
        500: {
            "description": "Internal server error",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}}
                    }
                }
            }
        }
    }
)
async def upload_image(file: UploadFile = File(...)):
    try:
        if not file:
            return JSONResponse(
                status_code=status.HTTP_400_BAD_REQUEST,
                content={"error": "No file provided"}
            )
        
        file_id = str(uuid.uuid4())
        
        # Read the file contents
        contents = await file.read()
        
        # Determine file extension or preserve filename metadata
        extension = os.path.splitext(file.filename)[1] if file.filename else ""
        meta_filename = f"{file_id}.meta"
        data_filename = f"{file_id}{extension}"
        
        data_path = os.path.join(UPLOAD_DIR, data_filename)
        meta_path = os.path.join(UPLOAD_DIR, meta_filename)
        
        # Save image data
        with open(data_path, "wb") as f:
            f.write(contents)
            
        # Save filename/content-type association for retrieval
        content_type = file.content_type or mimetypes.guess_type(file.filename or "")[0] or "application/octet-stream"
        with open(meta_path, "w") as f:
            f.write(content_type)
            
        return {"id": file_id}
    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": str(e)}
        )

@app.get(
    "/images/{imageId}",
    responses={
        200: {
            "description": "The image file being viewed. Mimetype of original image is be preserved.",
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
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}}
                    }
                }
            }
        },
        500: {
            "description": "Internal server error",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}}
                    }
                }
            }
        }
    }
)
async def get_image(imageId: str):
    try:
        meta_path = os.path.join(UPLOAD_DIR, f"{imageId}.meta")
        if not os.path.exists(meta_path):
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": "Image not found"}
            )
            
        # Find the data file starting with imageId
        matching_files = [f for f in os.listdir(UPLOAD_DIR) if f.startswith(imageId) and not f.endswith(".meta")]
        if not matching_files:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"error": "Image not found"}
            )
            
        data_filename = matching_files[0]
        data_path = os.path.join(UPLOAD_DIR, data_filename)
        
        with open(meta_path, "r") as f:
            content_type = f.read().strip()
            
        with open(data_path, "rb") as f:
            image_bytes = f.read()
            
        # Return response with correct media type and Content-Disposition inline to view in browser without triggering download recommendations
        safe_content_type = content_type if content_type.startswith("image/") else "application/octet-stream"
        return Response(
            content=image_bytes,
            media_type=safe_content_type,
            headers={
                "Content-Disposition": "inline",
                "X-Content-Type-Options": "nosniff"
            }
        )
    except Exception as e:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"error": str(e)}
        )

if __name__ == "__main__":
    uvicorn.run("__main__:app", host="0.0.0.0", port=5000, reload=False)
