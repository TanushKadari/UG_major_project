import os
import zipfile
import io
from flask import Flask, request, Response

app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert_zip_to_txt():
    if 'file' not in request.files:
        return "Invalid input: No file part", 400
    
    file = request.files['file']
    
    if file.filename == '':
        return "Invalid input: No selected file", 400
    
    if not file.filename.lower().endswith('.zip'):
        return "Invalid input: File must be a zip archive", 400

    try:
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
                        content_bytes = f.read()
                        # Try decoding as utf-8, fallback to latin-1
                        try:
                            content = content_bytes.decode('utf-8')
                        except UnicodeDecodeError:
                            content = content_bytes.decode('latin-1', errors='ignore')
                        
                        output_lines.append(f"--- File: {filename} ---\n")
                        output_lines.append(content)
                        output_lines.append("\n\n")
                except Exception:
                    # Skip files that cannot be read/opened inside the zip
                    continue

        combined_text = "".join(output_lines)
        
        return Response(
            combined_text,
            mimetype='text/plain',
            headers={"Content-Disposition": "attachment; filename=converted.txt"}
        )

    except zipfile.BadZipFile:
        return "Invalid input: Provided file is not a valid zip archive", 400
    except Exception as e:
        return f"Invalid input: {str(e)}", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
