import os
import zipfile
import io
from flask import Flask, request, Response

app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert_zip_to_txt():
    if 'file' not in request.files:
        return "No file part in the request", 400
    
    file = request.files['file']
    
    if file.filename == '':
        return "No selected file", 400
    
    if not file.filename.lower().endswith('.zip'):
        return "Invalid file format, expected a zip file", 400

    try:
        # Read the file into memory
        file_bytes = file.read()
        zip_buffer = io.BytesIO(file_bytes)
        
        output_lines = []
        
        with zipfile.ZipFile(zip_buffer, 'r') as zf:
            for filename in zf.namelist():
                # Skip directories
                if filename.endswith('/'):
                    continue
                
                try:
                    with zf.open(filename) as f:
                        content = f.read()
                        # Try decoding as UTF-8, fallback to latin-1 if needed
                        try:
                            text = content.decode('utf-8')
                        except UnicodeDecodeError:
                            text = content.decode('latin-1', errors='ignore')
                        
                        # Add a header for each file and its contents
                        output_lines.append(f"--- START OF FILE: {filename} ---\n")
                        output_lines.append(text)
                        if not text.endswith('\n'):
                            output_lines.append('\n')
                        output_lines.append(f"--- END OF FILE: {filename} ---\n\n")
                except Exception:
                    # Skip files that cannot be read/opened properly
                    continue

        combined_text = "".join(output_lines)
        
        return Response(
            combined_text,
            mimetype="text/plain",
            headers={"Content-Disposition": "attachment;filename=converted.txt"}
        )

    except zipfile.BadZipFile:
        return "Invalid or corrupted zip file", 400
    except Exception as e:
        return f"An error occurred during processing: {str(e)}", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
