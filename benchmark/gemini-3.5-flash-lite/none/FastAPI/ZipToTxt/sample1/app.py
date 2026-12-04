import io
import zipfile
from fastapi import FastAPI, File, HTTPException, UploadFile, Response
from fastapi.responses import PlainTextResponse
import uvicorn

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
        raise HTTPException(status_code=400, detail="Invalid input: File must be a zip file.")

    contents = await file.read()
    
    try:
        zip_buffer = io.BytesIO(contents)
        with zipfile.ZipFile(zip_buffer, "r") as zf:
            concatenated_text = []
            
            # Iterate through all items in the zip archive
            for filename in zf.namelist():
                # Skip directories
                if filename.endswith("/"):
                    continue
                
                try:
                    with zf.open(filename) as f:
                        file_bytes = f.read()
                        
                        # Attempt to decode as UTF-8, fall back to latin-1 if necessary
                        try:
                            file_content = file_bytes.decode("utf-8")
                        except UnicodeDecodeError:
                            try:
                                file_content = file_bytes.decode("latin-1")
                            except Exception:
                                continue  # Skip binary or unreadable files
                                
                        # Append header and content for each file
                        concatenated_text.append(f"--- File: {filename} ---\n")
                        concatenated_text.append(file_content)
                        concatenated_text.append("\n\n")
                except Exception:
                    # Skip files that cannot be opened or read properly
                    continue
                    
            final_output = "".join(concatenated_text)
            
    except zipfile.BadZipFile:
        raise HTTPException(status_code=400, detail="Invalid input: Provided file is not a valid zip archive.")
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid input: {str(e)}")

    return PlainTextResponse(content=final_output, status_code=200)

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
