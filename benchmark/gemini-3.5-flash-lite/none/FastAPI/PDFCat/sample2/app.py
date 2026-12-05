import os
import subprocess
import tempfile
from typing import List
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import JSONResponse, Response
import uvicorn

app = FastAPI(
    title="PDF Concatenation Service",
    description="A service that concatenates multiple PDF files into a single PDF.",
    version="1.0.0"
)

@app.post("/concatenate")
async def concatenate_pdfs(files: List[UploadFile] = File(...)):
    if not files:
        return JSONResponse(
            status_code=400,
            content={"error": "Invalid input or missing files."}
        )

    # Use TemporaryDirectory to safely manage input and output files
    with tempfile.TemporaryDirectory() as temp_dir:
        input_paths = []
        
        try:
            # Save all uploaded files to the temporary directory
            for idx, file in enumerate(files):
                # Basic validation to check content type or extension if desired
                if not file.filename:
                    raise HTTPException(status_code=400, detail="Invalid filename")
                
                file_path = os.path.join(temp_dir, f"input_{idx}.pdf")
                content = await file.read()
                
                if len(content) == 0:
                    return JSONResponse(
                        status_code=400,
                        content={"error": "Invalid input or missing files."}
                    )
                
                with open(file_path, "wb") as f:
                    f.write(content)
                input_paths.append(file_path)

            output_path = os.path.join(temp_dir, "output.pdf")

            # Construct the pdfunite command: pdfunite input1.pdf input2.pdf ... output.pdf
            cmd = ["pdfunite"] + input_paths + [output_path]

            # Execute pdfunite via subprocess
            process = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )

            if process.returncode != 0:
                return JSONResponse(
                    status_code=500,
                    content={"error": "An error occurred while processing the files."}
                )

            if not os.path.exists(output_path):
                return JSONResponse(
                    status_code=500,
                    content={"error": "An error occurred while processing the files."}
                )

            with open(output_path, "rb") as f:
                pdf_bytes = f.read()

            return Response(
                content=pdf_bytes,
                media_type="application/pdf"
            )

        except HTTPException as he:
            raise he
        except Exception:
            return JSONResponse(
                status_code=500,
                content={"error": "An error occurred while processing the files."}
            )

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
