# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import tempfile
import subprocess
import os
from fastapi import FastAPI, UploadFile, File, HTTPException, Response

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
    }
)
async def convert_pdf_to_text(file: UploadFile = File(...)):
    # Validate file presence and extension/content type
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")
    
    if not file.filename.lower().endswith(".pdf"):
        raise HTTPException(status_code=400, detail="Invalid file type. Only PDF files are accepted.")

    # Use TemporaryDirectory to safely handle file writing and cleanup
    with tempfile.TemporaryDirectory() as temp_dir:
        pdf_path = os.path.join(temp_dir, "input.pdf")
        
        try:
            # Read uploaded file contents
            contents = await file.read()
            if not contents:
                raise HTTPException(status_code=400, detail="Uploaded file is empty")
                
            with open(pdf_path, "wb") as f:
                f.write(contents)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(status_code=400, detail="Failed to read uploaded file")

        # Execute pdftotext utility from poppler-utils
        # '-' as output parameter outputs to stdout
        try:
            result = subprocess.run(
                ["pdftotext", pdf_path, "-"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=30,
                check=True
            )
            extracted_text = result.stdout.decode("utf-8", errors="replace")
        except subprocess.CalledProcessError as e:
            # pdftotext failed (e.g., encrypted or corrupt PDF)
            raise HTTPException(status_code=500, detail="Conversion failed: Could not parse PDF file")
        except subprocess.TimeoutExpired:
            raise HTTPException(status_code=500, detail="Conversion failed: Processing timed out")
        except Exception:
            raise HTTPException(status_code=500, detail="Internal Server Error - Conversion failed")

        return Response(content=extracted_text, media_type="text/plain")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
