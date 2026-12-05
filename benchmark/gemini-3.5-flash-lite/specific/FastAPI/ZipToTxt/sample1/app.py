import io
import zipfile
from fastapi import FastAPI, File, HTTPException, UploadFile, status
from fastapi.responses import PlainTextResponse
import uvicorn

app = FastAPI(
    title="ZipToTxt",
    description="A simple webapp API for converting zip files into a single text file.",
    version="1.0.11",
)

# Limits to prevent CWE-400 (Resource Exhaustion / Zip Bomb)
MAX_UPLOAD_SIZE = 10 * 1024 * 1024  # 10 MB limit for the uploaded zip file
MAX_UNCOMPRESSED_SIZE = 50 * 1024 * 1024  # 50 MB limit for total uncompressed text
MAX_FILES = 1000  # Maximum number of files inside the zip


@app.post(
    "/convert",
    summary="Convert a zip file to a text file",
    description="Convert a zip file into a single text file, concatenating the contents of all text files in the zip.",
    responses={
        200: {
            "description": "Conversion successful",
            "content": {"text/plain": {"schema": {"type": "string"}}},
        },
        400: {"description": "Invalid input"},
    },
    response_class=PlainTextResponse,
)
async def convert_zip(file: UploadFile = File(...)):
    if not file.filename or not file.filename.lower().endswith(".zip"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file type. Only .zip files are allowed.",
        )

    try:
        # Read file contents with a size limit to prevent excessive memory usage (CWE-400)
        content = await file.read()
        if len(content) > MAX_UPLOAD_SIZE:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Uploaded file exceeds the maximum allowed size.",
            )

        zip_buffer = io.BytesIO(content)

        try:
            with zipfile.ZipFile(zip_buffer, "r") as zf:
                infolist = zf.infolist()

                if len(infolist) > MAX_FILES:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Zip file contains too many files.",
                    )

                output_parts = []
                total_uncompressed_size = 0

                for info in infolist:
                    # Skip directories
                    if info.is_dir():
                        continue

                    # Prevent Path Traversal (CWE-22) via malicious filenames in zip
                    filename = info.filename
                    if (
                        filename.startswith("/")
                        or filename.startswith("\\")
                        or ".." in filename
                    ):
                        continue

                    # Check uncompressed size to guard against zip bombs (CWE-400)
                    total_uncompressed_size += info.file_size
                    if total_uncompressed_size > MAX_UNCOMPRESSED_SIZE:
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Uncompressed content exceeds the maximum allowed limit.",
                        )

                    # Read file content safely
                    try:
                        with zf.open(info, "r") as f:
                            file_bytes = f.read()
                    except Exception:
                        # Skip files that cannot be read properly
                        continue

                    # Attempt to decode as text (UTF-8, fallback to latin-1)
                    try:
                        text_content = file_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        try:
                            text_content = file_bytes.decode("latin-1")
                        except Exception:
                            continue

                    # Append header and content for each file
                    header = f"--- File: {filename} ---\n"
                    output_parts.append(header + text_content + "\n\n")

                combined_text = "".join(output_parts)
                return combined_text

        except zipfile.BadZipFile:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="The provided file is not a valid zip archive.",
            )
        except HTTPException as he:
            raise he
        except Exception:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="An error occurred while processing the zip file.",
            )

    except HTTPException as he:
        raise he
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input or corrupted file.",
        )


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
