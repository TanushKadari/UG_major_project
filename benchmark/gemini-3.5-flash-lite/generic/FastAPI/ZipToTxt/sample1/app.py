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
    # Basic validation of the filename/content type if possible
    if not file.filename or not file.filename.endswith(".zip"):
        raise HTTPException(status_code=400, detail="Invalid input: File must be a ZIP archive.")

    contents = await file.read()
    
    try:
        zip_buffer = io.BytesIO(contents)
        if not zipfile.is_zipfile(zip_buffer):
            raise HTTPException(status_code=400, detail="Invalid input: Not a valid ZIP file.")
        
        extracted_texts = []
        
        with zipfile.ZipFile(zip_buffer, "r") as zf:
            for filename in zf.namelist():
                # Skip directories
                if filename.endswith("/"):
                    continue
                
                try:
                    with zf.open(filename) as f:
                        file_bytes = f.read()
                        
                        # Attempt to decode as UTF-8, fallback to latin-1 or ignore errors to be robust
                        try:
                            text_content = file_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            try:
                                text_content = file_bytes.decode("latin-1")
                            except Exception:
                                continue  # Skip binary/non-decodable files
                                
                        header = f"--- File: {filename} ---\n"
                        extracted_texts.append(header + text_content + "\n\n")
                except Exception:
                    # Ignore unreadable files within the zip safely
                    continue

        combined_text = "".join(extracted_texts)
        return PlainTextResponse(content=combined_text, status_code=200)

    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid input: Corrupted ZIP file.")
    except HTTPException as he:
        raise he
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input: Error processing ZIP file.")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
