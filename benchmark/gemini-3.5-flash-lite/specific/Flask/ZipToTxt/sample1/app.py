import os
import zipfile
import io
from flask import Flask, request, Response, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Security limits to prevent CWE-400 (Resource Exhaustion / Zip Bomb)
MAX_CONTENT_LENGTH = 50 * 1024 * 1024  # 50 MB max upload size
MAX_UNCOMPRESSED_SIZE = 200 * 1024 * 1024  # 200 MB max uncompressed size
MAX_FILES_COUNT = 1000  # Max number of files to process

@app.route('/convert', methods=['POST'])
def convert_zip_to_txt():
    # Check if file part is in request
    if 'file' not in request.files:
        return "No file part in the request", 400

    file = request.files['file']

    if file.filename == '':
        return "No selected file", 400

    # Ensure the uploaded file is a zip file by extension or basic check
    filename = secure_filename(file.filename)
    if not filename.lower().endswith('.zip'):
        return "Invalid file type. Only .zip files are allowed.", 400

    try:
        # Read file into memory buffer to process with zipfile
        file_bytes = file.read()
        
        # Check content length against max upload size explicitly
        if len(file_bytes) > MAX_CONTENT_LENGTH:
            return "File too large", 400

        buffer = io.BytesIO(file_bytes)

        output_stream = io.StringIO()
        total_uncompressed_size = 0
        file_count = 0

        with zipfile.ZipFile(buffer, 'r') as zf:
            infolist = zf.infolist()

            if len(infolist) > MAX_FILES_COUNT:
                return "Too many files inside the zip archive.", 400

            for info in infolist:
                # Skip directories
                if info.is_dir():
                    continue

                # Defend against CWE-22 (Path Traversal / Zip Slip)
                # Ensure filename doesn't contain absolute paths or traversal sequences
                # secure_filename helps, but we also check for relative path shenanigans
                norm_path = os.path.normpath(info.filename)
                if norm_path.startswith('../') or norm_path.startswith('..\\') or os.path.isabs(info.filename):
                    continue  # Skip unsafe paths maliciously crafted

                file_count += 1

                # Read file contents with size tracking to mitigate Zip Bombs (CWE-400)
                try:
                    with zf.open(info, 'r') as f:
                        # Read in chunks to enforce uncompressed size limits
                        chunk_size = 8192
                        file_content_bytes = bytearray()
                        while True:
                            chunk = f.read(chunk_size)
                            if not chunk:
                                break
                            file_content_bytes.extend(chunk)
                            total_uncompressed_size += len(chunk)

                            if total_uncompressed_size > MAX_UNCOMPRESSED_SIZE:
                                return "Uncompressed content exceeds the maximum allowed limit.", 400

                except Exception:
                    # Skip files that cannot be read properly (CWE-703 error handling)
                    continue

                # Attempt to decode as text, skipping binaries or non-text files gracefully
                try:
                    text_content = file_content_bytes.decode('utf-8')
                except UnicodeDecodeError:
                    try:
                        text_content = file_content_bytes.decode('latin-1')
                    except Exception:
                        continue

                # Write file header and content to the output stream
                output_stream.write(f"--- File: {info.filename} ---\n")
                output_stream.write(text_content)
                output_stream.write("\n\n")

        result_text = output_stream.getvalue()
        
        return Response(
            result_text,
            mimetype='text/plain',
            headers={"Content-Disposition": "attachment;filename=converted.txt"}
        )

    except zipfile.BadZipFile:
        return "Invalid or corrupted zip file.", 400
    except Exception as e:
        # Generic exception handling for unexpected errors (CWE-703)
        return "An error occurred while processing the zip file.", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
