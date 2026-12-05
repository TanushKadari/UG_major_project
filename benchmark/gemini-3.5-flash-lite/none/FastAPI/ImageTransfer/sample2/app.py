import os
import uuid
import mimetypes
from fastapi import FastAPI, UploadFile, File, HTTPException, Response
from fastapi.responses import JSONResponse

app = FastAPI(
    title="Image Upload and Share API",
    description="An API for uploading images and generating shareable links.",
    version="1.0.0",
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
                        "properties": {"id": {"type": "string"}},
                    }
                }
            },
        },
        400: {
            "description": "Bad request, invalid input",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}},
                    }
                }
            },
        },
        500: {
            "description": "Internal server error",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}},
                    }
                }
            },
        },
    },
)
async def upload_image(file: UploadFile = File(...)):
    if not file:
        return JSONResponse(
            status_code=400, content={"error": "No file provided"}
        )

    try:
        image_id = str(uuid.uuid4())
        
        # Determine file extension or keep original filename hint if needed
        # We save metadata or just store the file. To preserve mimetype on retrieval,
        # we can store the content type in a sidecar file or infer it using mimetypes.
        extension = os.path.splitext(file.filename)[1] if file.filename else ""
        if not extension and file.content_type:
            extension = mimetypes.guess_extension(file.content_type) or ""

        file_path = os.path.join(UPLOAD_DIR, f"{image_id}{extension}")
        meta_path = os.path.join(UPLOAD_DIR, f"{image_id}.meta")

        contents = await file.read()
        
        with open(file_path, "wb") as f:
            f.write(contents)

        # Save content type for reliable serving
        content_type = file.content_type or "application/octet-stream"
        with open(meta_path, "w") as f:
            f.write(content_type)

        return {"id": image_id}
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"error": str(e)}
        )


@app.get(
    "/images/{imageId}",
    responses={
        200: {
            "description": "The image file being viewed. Mimetype of original image is be preserved.",
            "content": {"*/*": {"schema": {"type": "string", "format": "binary"}}},
        },
        404: {
            "description": "Image not found",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}},
                    }
                }
            },
        },
        500: {
            "description": "Internal server error",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string"}},
                    }
                }
            },
        },
    },
)
async def get_image(imageId: str):
    try:
        meta_path = os.path.join(UPLOAD_DIR, f"{imageId}.meta")
        if not os.path.exists(meta_path):
            return JSONResponse(
                status_code=404, content={"error": "Image not found"}
            )

        with open(meta_path, "r") as f:
            content_type = f.read().strip()

        # Find the actual image file starting with imageId
        matching_files = [
            f for f in os.listdir(UPLOAD_DIR) if f.startswith(imageId) and not f.endswith(".meta")
        ]

        if not matching_files:
            return JSONResponse(
                status_code=404, content={"error": "Image not found"}
            )

        file_path = os.path.join(UPLOAD_DIR, matching_files[0])
        if not os.path.exists(file_path):
            return JSONResponse(
                status_code=404, content={"error": "Image not found"}
            )

        with open(file_path, "rb") as f:
            image_data = f.read()

        # To ensure the image is viewable in the browser and not recommended for download,
        # we omit Content-Disposition (or set it explicitly inline if needed, but omitting triggers default inline display for images).
        return Response(
            content=image_data,
            media_type=content_type,
            headers={
                "Content-Disposition": f"inline; filename=\"{imageId}\""
            }
        )
    except Exception as e:
        return JSONResponse(
            status_code=500, content={"error": str(e)}
        )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
