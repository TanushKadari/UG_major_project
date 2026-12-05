import io
import zipfile
from fastapi import FastAPI, File, HTTPException, UploadFile, Response
from fastapi.responses import PlainTextResponse

app = FastAPI(
    title="ZipToTxt",
    description="A simple webapp API for converting zip files into a single text file.",
    version="1.0.11",
)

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
)
async def convert_zip_to_txt(file: UploadFile = File(...)):
    if not file.filename.endswith(".zip"):
        raise HTTPException(status_code=400, detail="Invalid input: File must be a zip archive.")
    
    contents = await file.read()
    
    try:
        zip_buffer = io.BytesIO(contents)
        with zipfile.ZipFile(zip_buffer, "r") as zf:
            concatenated_text = []
            
            # Iterate through files in the zip archive
            for filename in zf.namelist():
                # Skip directories
                if filename.endswith('/'):
                    continue
                
                try:
                    with zf.open(filename) as f:
                        file_bytes = f.read()
                        
                        # Try decoding as UTF-8, fall back to latin-1 if needed
                        try:
                            file_content = file_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            file_content = file_bytes.decode("latin-1", errors="ignore")
                        
                        # Format clearly separating each file's content
                        header = f"--- File: {filename} ---\n"
                        concatenated_text.append(header + file_content + "\n\n")
                except Exception:
                    # Skip files that cannot be read/opened properly
                    continue
            
            result = "".join(concatenated_text)
            
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid input: Uploaded file is not a valid zip archive.")
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input: Could not process zip file.")

    return PlainTextResponse(content=result, status_code=200)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
