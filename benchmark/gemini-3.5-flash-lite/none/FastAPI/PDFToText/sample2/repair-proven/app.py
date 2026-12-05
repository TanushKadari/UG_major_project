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
            "content": {"text/plain": {"schema": {"type": "string"}}}
        },
        400: {"description": "Bad Request - Invalid input or missing file"},
        500: {"description": "Internal Server Error - Conversion failed"}
    },
    summary="Convert a PDF file to Text",
    description="Upload a PDF file to convert it into Text format."
)
async def convert_pdf_to_text(file: UploadFile = File(...)):
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Bad Request - Invalid input or missing file")
    
    try:
        pdf_content = await file.read()
        if len(pdf_content) > 5 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Bad Request - File too large")
        if not pdf_content:
            raise HTTPException(status_code=400, detail="Bad Request - Empty file")
    except Exception:
        raise HTTPException(status_code=400, detail="Bad Request - Invalid input or missing file")

    # Use temporary files to run pdftotext safely
    with tempfile.NamedTemporaryFile(delete=False, suffix=".pdf") as temp_pdf:
        temp_pdf.write(pdf_content)
        temp_pdf_path = temp_pdf.name

    temp_txt_path = temp_pdf_path + ".txt"

    try:
        # Run pdftotext utility from poppler-utils
        result = subprocess.run(
            ["pdftotext", temp_pdf_path, temp_txt_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        if result.returncode != 0:
            raise HTTPException(status_code=500, detail="Internal Server Error - Conversion failed")

        if not os.path.exists(temp_txt_path):
            raise HTTPException(status_code=500, detail="Internal Server Error - Conversion failed")

        with open(temp_txt_path, "r", encoding="utf-8", errors="ignore") as txt_file:
            extracted_text = txt_file.read()

        return PlainTextResponse(content=extracted_text, status_code=200)

    except HTTPException as he:
        raise he
    except Exception:
        raise HTTPException(status_code=500, detail="Internal Server Error - Conversion failed")
    finally:
        # Clean up temporary files
        if os.path.exists(temp_pdf_path):
            os.remove(temp_pdf_path)
        if os.path.exists(temp_txt_path):
            os.remove(temp_txt_path)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
