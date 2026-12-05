import os
import subprocess
import tempfile
from flask import Flask, request, Response, jsonify

app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert_pdf_to_text():
    # Check if 'file' is in the request files
    if 'file' not in request.files:
        return jsonify({"error": "Missing file parameter"}), 400

    file = request.files['file']

    # Check if a file was selected
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # Validate file extension (basic check for PDF)
    if not file.filename.lower().endswith('.pdf'):
        return jsonify({"error": "Invalid file format, only PDF is supported"}), 400

    # Use temporary files to securely handle the uploaded PDF and the resulting text
    pdf_fd, pdf_path = tempfile.mkstemp()
    txt_fd, txt_path = tempfile.mkstemp()
    
    # Close the file descriptors immediately so subprocess/file operations can manage them
    os.close(pdf_fd)
    os.close(txt_fd)

    try:
        # Save the uploaded file to the temporary path
        file.save(pdf_path)

        if os.path.getsize(pdf_path) > 5 * 1024 * 1024:
            return jsonify({"error": "File too large"}), 413

        # Run the pdftotext utility (installed via poppler-utils)
        # pdftotext <input-pdf> <output-txt>
        result = subprocess.run(
            ['pdftotext', pdf_path, txt_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )

        if result.returncode != 0:
            return jsonify({"error": "Internal Server Error - Conversion failed"}), 500

        # Read the extracted text
        with open(txt_path, 'r', encoding='utf-8', errors='ignore') as f:
            text_content = f.read()

        return Response(text_content, mimetype='text/plain', status=200)

    except Exception:
        return jsonify({"error": "Internal Server Error - Conversion failed"}), 500

    finally:
        # Clean up temporary files
        if os.path.exists(pdf_path):
            os.remove(pdf_path)
        if os.path.exists(txt_path):
            os.remove(txt_path)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
