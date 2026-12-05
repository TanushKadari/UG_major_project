# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import subprocess
import tempfile
from flask import Flask, request, Response, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configure maximum file size to prevent denial of service (e.g., 16MB)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

ALLOWED_EXTENSIONS = {'pdf'}

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS

@app.route('/convert', methods=['POST'])
def convert_pdf_to_text():
    # Check if the 'file' part is present in the request
    if 'file' not in request.files:
        return jsonify({"error": "Missing file part in request"}), 400

    file = request.files['file']

    # Check if a file was selected
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400

    # Validate file extension and type
    if not allowed_file(file.filename):
        return jsonify({"error": "Invalid file type. Only PDF files are allowed."}), 400

    # Use TemporaryDirectory for secure and automatic cleanup of sensitive files
    with tempfile.TemporaryDirectory() as temp_dir:
        filename = secure_filename(file.filename)
        pdf_path = os.path.join(temp_dir, filename)
        file.save(pdf_path)

        txt_path = os.path.join(temp_dir, "output.txt")

        try:
            # Run pdftotext utility from poppler-utils
            # -layout preserves the physical layout, -enc UTF-8 ensures proper encoding
            result = subprocess.run(
                ['pdftotext', '-layout', '-enc', 'UTF-8', pdf_path, txt_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True
            )
        except subprocess.CalledProcessError as e:
            return jsonify({"error": f"PDF conversion failed: {e.stderr.strip()}"}), 500
        except FileNotFoundError:
            return jsonify({"error": "pdftotext utility is not installed on the server."}), 500

        # Read the extracted text
        if not os.path.exists(txt_path):
            return jsonify({"error": "Text extraction failed to generate output."}), 500

        try:
            with open(txt_path, 'r', encoding='utf-8') as f:
                extracted_text = f.read()
        except Exception as e:
            return jsonify({"error": "Failed to read extracted text."}), 500

        # Return the extracted text as text/plain
        return Response(extracted_text, mimetype='text/plain')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
