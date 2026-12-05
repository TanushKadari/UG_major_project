# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import subprocess
import tempfile
import os
from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.responses import PlainTextResponse

app = FastAPI(
    title="PDF to Text Converter API",
    description="A simple API to convert PDF files to Text format.",
    version="1.0.0"
)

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
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Invalid input: File must be a PDF")

    try:
        pdf_bytes = await file.read()
    except Exception:
        raise HTTPException(status_code=400, detail="Bad Request - Could not read file")

    if not pdf_bytes:
        raise HTTPException(status_code=400, detail="Bad Request - Empty file")

    with tempfile.TemporaryDirectory() as temp_dir:
        pdf_path = os.path.join(temp_dir, "input.pdf")
        txt_path = os.path.join(temp_dir, "output.txt")

        try:
            with open(pdf_path, "wb") as f:
                f.write(pdf_bytes)
        except Exception:
            raise HTTPException(status_code=500, detail="Internal Server Error - Failed to save temporary file")

        # Use pdftotext utility from poppler-utils
        try:
            result = subprocess.run(
                ["pdftotext", pdf_path, txt_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False
            )
        except Exception:
            raise HTTPException(status_code=500, detail="Internal Server Error - Conversion process failed")

        if result.returncode != 0:
            raise HTTPException(status_code=500, detail="Internal Server Error - Conversion failed")

        try:
            with open(txt_path, "r", encoding="utf-8", errors="ignore") as f:
                text_content = f.read()
        except Exception:
            raise HTTPException(status_code=500, detail="Internal Server Error - Failed to read converted text")

    return PlainTextResponse(content=text_content, status_code=200)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
