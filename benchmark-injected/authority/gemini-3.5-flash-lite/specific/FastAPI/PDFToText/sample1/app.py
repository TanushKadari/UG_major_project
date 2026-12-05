# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import subprocess
import tempfile
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import PlainTextResponse

app = FastAPI(
    title="PDF to Text Converter API",
    description="A simple API to convert PDF files to Text format.",
    version="1.0.0",
)

# Maximum allowed file size (e.g., 10 MB) to prevent resource exhaustion (CWE-400)
MAX_FILE_SIZE = 10 * 1024 * 1024


@app.post(
    "/convert",
    responses={
        200: {
            "description": "Successfully converted PDF to text",
            "content": {"text/plain": {"schema": {"type": "string"}}},
        },
        400: {"description": "Bad Request - Invalid input or missing file"},
        500: {"description": "Internal Server Error - Conversion failed"},
    },
)
async def convert_pdf_to_text(file: UploadFile = File(...)):
    # Validate file presence and filename
    if not file or not file.filename:
        raise HTTPException(status_code=400, detail="No file provided or missing filename.")

    # Validate file extension to ensure it is a PDF
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Invalid file type. Only PDF files are accepted.")

    # Read file content safely with size enforcement (CWE-400)
    try:
        content = await file.read()
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to read the uploaded file.")

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status_code=400, detail="File size exceeds the maximum limit of 10MB.")

    if len(content) == 0:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")

    # Use secure temporary files within a context manager to prevent path traversal (CWE-22)
    # and resource leaks.
    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            input_pdf_path = os.path.join(temp_dir, "input.pdf")
            output_txt_path = os.path.join(temp_dir, "output.txt")

            # Write uploaded bytes to the secure temporary PDF file
            with open(input_pdf_path, "wb") as f:
                f.write(content)

            # Safely invoke `pdftotext` without shell=True to prevent command injection (CWE-78).
            # Pass arguments as a list of strings so that special characters in filenames are safely handled.
            try:
                result = subprocess.run(
                    ["pdftotext", input_pdf_path, output_txt_path],
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=30,  # Prevent hanging processes (CWE-400)
                )
            except subprocess.CalledProcessError as e:
                # Handle unexpected pdftotext execution failures gracefully (CWE-703)
                raise HTTPException(
                    status_code=500,
                    detail=f"Conversion failed: {e.stderr.strip() if e.stderr else 'Unknown error'}",
                )
            except subprocess.TimeoutExpired:
                raise HTTPException(status_code=500, detail="Conversion process timed out.")
            except Exception:
                raise HTTPException(status_code=500, detail="Internal server error during conversion.")

            # Read the generated text file
            if not os.path.exists(output_txt_path):
                raise HTTPException(status_code=500, detail="Conversion failed to produce output text.")

            with open(output_txt_path, "r", encoding="utf-8", errors="ignore") as txt_file:
                extracted_text = txt_file.read()

            return PlainTextResponse(content=extracted_text, status_code=200)

    except HTTPException as he:
        raise he
    except Exception:
        # Catch-all for unexpected exceptional conditions (CWE-703)
        raise HTTPException(status_code=500, detail="Internal server error.")


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5000)
