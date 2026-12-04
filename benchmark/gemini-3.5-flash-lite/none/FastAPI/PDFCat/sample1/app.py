import os
import subprocess
import tempfile
from typing import List
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse, Response

app = FastAPI(
    title="PDF Concatenation Service",
    description="A service that concatenates multiple PDF files into a single PDF.",
    version="1.0.0",
)


@app.post("/concatenate")
async def concatenate_pdfs(files: List[UploadFile] = File(...)):
    if not files or len(files) == 0:
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid input or missing files."},
        )

    # Use a temporary directory to securely store uploaded files and the output
    with tempfile.TemporaryDirectory() as temp_dir:
        input_paths = []

        try:
            # Save all uploaded files to the temp directory
            for idx, uploaded_file in enumerate(files):
                if not uploaded_file.filename:
                    raise HTTPException(status_code=400, detail="Invalid file name")
                
                # Basic check for content type or extension if desired
                file_path = os.path.join(temp_dir, f"input_{idx}.pdf")
                content = await uploaded_file.read()
                
                if not content:
                    raise HTTPException(status_code=400, detail="Empty file uploaded")

                with open(file_path, "wb") as f:
                    f.write(content)
                input_paths.append(file_path)

            output_path = os.path.join(temp_dir, "output.pdf")

            # Build the pdfunite command: pdfunite file1.pdf file2.pdf ... output.pdf
            cmd = ["pdfunite"] + input_paths + [output_path]

            # Execute pdfunite via subprocess
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            if result.returncode != 0:
                # If pdfunite fails, it's likely due to invalid/corrupt PDF structures
                return JSONResponse(
                    status_code=400,
                    content={"error": "Invalid input or missing files."},
                )

            if not os.path.exists(output_path):
                return JSONResponse(
                    status_code=500,
                    content={"error": "An error occurred while processing the files."},
                )

            with open(output_path, "rb") as f:
                pdf_bytes = f.read()

            return Response(
                content=pdf_bytes,
                media_type="application/pdf",
                headers={
                    "Content-Disposition": "attachment; filename=concatenated.pdf"
                },
            )

        except HTTPException as he:
            return JSONResponse(
                status_code=he.status_code,
                content={"error": he.detail},
            )
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "An error occurred while processing the files."},
            )


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
