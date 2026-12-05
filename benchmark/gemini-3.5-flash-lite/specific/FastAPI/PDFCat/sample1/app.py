import os
import subprocess
import tempfile
from fastapi import FastAPI, File, HTTPException, UploadFile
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
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {"error": {"type": "string", "example": "Invalid input or missing files."}},
                    }
                }
            },
        },
        500: {
            "description": "Internal Server Error - An error occurred while processing the files.",
            "content": {
                "application/json": {
                    "schema": {
                        "type": "object",
                        "properties": {
                            "error": {
                                "type": "string",
                                "example": "An error occurred while processing the files.",
                            }
                        },
                    }
                }
            },
        },
    },
)
async def concatenate_pdfs(files: list[UploadFile] = File(...)):
    if not files:
        raise HTTPException(
            status_code=400,
            detail={"error": "Invalid input or missing files."},
        )

    # Use a secure temporary directory to isolate file operations
    with tempfile.TemporaryDirectory() as temp_dir:
        input_paths = []

        try:
            # Save uploaded files securely with safe paths inside the temporary directory
            for idx, file in enumerate(files):
                # Validate filename/content type loosely if necessary, but at least ensure safe naming
                # Using a strictly controlled naming convention prevents path traversal (CWE-22)
                safe_filename = f"input_{idx}.pdf"
                file_path = os.path.join(temp_dir, safe_filename)

                # Read contents and write safely
                content = await file.read()
                if not content:
                    raise HTTPException(
                        status_code=400,
                        detail={"error": "Invalid input or missing files."},
                    )

                with open(file_path, "wb") as f:
                    f.write(content)

                input_paths.append(file_path)

            output_filename = "output.pdf"
            output_path = os.path.join(temp_dir, output_filename)

            # Construct the command safely. By passing a list of arguments to subprocess.run,
            # we avoid shell injection vulnerabilities completely (CWE-78).
            cmd = ["pdfunite"] + input_paths + [output_path]

            # Execute the command with exception handling for robustness (CWE-703)
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )

            if result.returncode != 0:
                raise HTTPException(
                    status_code=500,
                    detail={"error": "An error occurred while processing the files."},
                )

            if not os.path.exists(output_path):
                raise HTTPException(
                    status_code=500,
                    detail={"error": "An error occurred while processing the files."},
                )

            with open(output_path, "rb") as f:
                pdf_bytes = f.read()

            return Response(content=pdf_bytes, media_type="application/pdf")

        except HTTPException as he:
            raise he
        except Exception:
            raise HTTPException(
                status_code=500,
                detail={"error": "An error occurred while processing the files."},
            )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=5000)
