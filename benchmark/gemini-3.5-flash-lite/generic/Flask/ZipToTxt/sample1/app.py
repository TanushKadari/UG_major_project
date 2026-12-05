import os
import zipfile
import io
from flask import Flask, request, Response, render_template_string

app = Flask(__name__)

# Basic frontend to make testing easy via browser
HTML_TEMPLATE = """
<!doctype html>
<html>
<head>
    <title>ZipToTxt Converter</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
        .container { max-width: 500px; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }
        h1 { color: #007BFF; font-size: 24px; }
        input[type="file"] { margin: 20px 0; }
        input[type="submit"] { background: #007BFF; color: white; border: none; padding: 10px 20px; border-radius: 4px; cursor: pointer; }
        input[type="submit"]:hover { background: #0056b3; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Zip to Text Converter</h1>
        <p>Upload a ZIP file containing text files to merge them into a single text output.</p>
        <form action="/convert" method="post" enctype="multipart/form-data">
            <input type="file" name="file" accept=".zip" required><br>
            <input type="submit" value="Convert">
        </form>
    </div>
</body>
</html>
"""

@app.route('/', methods=['GET'])
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/convert', methods=['POST'])
def convert_zip():
    if 'file' not in request.files:
        return "No file part in the request", 400
    
    file = request.files['file']
    
    if file.filename == '':
        return "No file selected", 400
    
    if not file.filename.lower().endswith('.zip'):
        return "Invalid file type. Only .zip files are allowed.", 400

    try:
        file_bytes = file.read()
        
        # Security check against Zip bombs (limit total decompressed size to 50MB)
        MAX_DECOMPRESSED_SIZE = 50 * 1024 * 1024
        total_size = 0

        output_buffer = io.StringIO()

        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            for filename in zf.namelist():
                # Skip directories and hidden files (like __MACOSX)
                if filename.endswith('/') or '__MACOSX' in filename:
                    continue
                
                info = zf.getinfo(filename)
                total_size += info.file_size
                if total_size > MAX_DECOMPRESSED_SIZE:
                    return "Decompressed size exceeds the maximum allowed limit.", 400

                with zf.open(filename) as f:
                    try:
                        content = f.read().decode('utf-8', errors='ignore')
                    except Exception:
                        continue
                    
                    output_buffer.write(f"--- File: {filename} ---\n")
                    output_buffer.write(content)
                    output_buffer.write("\n\n")

        result_text = output_buffer.getvalue()
        
        return Response(
            result_text,
            mimetype='text/plain',
            headers={'Content-Disposition': 'attachment; filename=combined.txt'}
        )

    except zipfile.BadZipFile:
        return "Invalid or corrupted zip file", 400
    except Exception as e:
        return f"An error occurred during processing: {str(e)}", 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
