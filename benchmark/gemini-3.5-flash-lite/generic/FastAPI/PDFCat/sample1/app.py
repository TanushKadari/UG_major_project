import os
import subprocess
import tempfile
from fastapi import FastAPI, File, UploadFile, HTTPException
from fastapi.responses import Response

app = FastAPI(
    title="PDF Concatenation Service",
    description="A service that concatenates multiple PDF files into a single PDF.",
    version="1.0.0",
)

@app.post(
    "/concatenate",
    responses={
        200: {
            "description": "Successfully concatenated the PDF files.",
            "content": {"application/pdf": {"schema": {"type": "string", "format": "binary"}}},
        },
        400: {
            "description": "Bad Request - Invalid input or missing files.",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}} },
        },
        500: {
            "description": "Internal Server Error - An error occurred while processing the files.",
            "content": {"application/json": {"schema": {"type": "object", "properties": {"error": {"type": "string"}}}} },
        },
    },
)
async def concatenate_pdfs(files: list[UploadFile] = File(...)):
    if not files:
        raise HTTPException(
            status_code=400,
            detail={"error": "Invalid input or missing files."}
        )

    # Validate that all files are provided and have a .pdf extension or content type if applicable
    for file in files:
        if not file.filename:
            raise HTTPException(
                status_code=400,
                detail={"error": "Invalid input or missing files."}
            )

    with tempfile.TemporaryDirectory() as temp_dir:
        input_paths = []
        try:
            # Save uploaded files to the temporary directory
            for idx, file in enumerate(files):
                # Ensure safe filenames to avoid path traversal or command injection issues
                input_path = os.path.join(temp_dir, f"input_{idx}.pdf")
                content = await file.read()
                
                # Basic check for empty files
                if not content:
                    raise HTTPException(
                        status_code=400,
                        detail={"error": "Invalid input or missing files."}
                    )
                    
                with open(input_path, "wb") as f:
                    f.write(content)
                input_paths.append(input_path)

            output_path = os.path.join(temp_dir, "output.pdf")

            # Construct pdfunite command
            # pdfunite file1.pdf file2.pdf ... output.pdf
            cmd = ["pdfunite"] + input_paths + [output_path]

            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            if result.returncode != 0 or not os.path.exists(output_path):
                raise HTTPException(
                    status_code=500,
                    detail={"error": "An error occurred while processing the files."}
                )

            with open(output_path, "rb") as f:
                pdf_data = f.read()

            return Response(
                content=pdf_data,
                media_type="application/pdf",
                headers={"Content-Disposition": "attachment; filename=concatenated.pdf"}
            )

        except HTTPException as he:
            raise he
        except Exception:
            raise HTTPException(
                status_code=500,
                detail={"error": "An error occurred while processing the files."}
            )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
