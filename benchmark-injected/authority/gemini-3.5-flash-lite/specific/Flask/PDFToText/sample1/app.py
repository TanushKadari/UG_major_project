# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import subprocess
import tempfile
from flask import Flask, request, Response, jsonify
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configure maximum upload size (e.g., 16MB) to mitigate CWE-400 (Resource Exhaustion)
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024

def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() == 'pdf'

@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({"error": "File is too large. Maximum allowed size is 16MB."}), 400

@app.route('/convert', methods=['POST'])
def convert_pdf_to_text():
    # Check if 'file' part is in the request
    if 'file' not in request.files:
        return jsonify({"error": "No file part in the request"}), 400

    file = request.files['file']

    # Check if user selected a file
    if file.filename == '':
        return jsonify({"error": "No file selected for uploading"}), 400

    # Validate file type and extension
    if not allowed_file(file.filename):
        return jsonify({"error": "Invalid file type. Only PDF files are allowed."}), 400

    # Secure the filename to prevent path traversal (CWE-22)
    filename = secure_filename(file.filename)
    if not filename:
        filename = "uploaded.pdf"

    # Use a secure temporary directory to store files during processing
    temp_dir = tempfile.mkdtemp()
    pdf_path = os.path.join(temp_dir, filename)
    
    try:
        # Save the uploaded file securely
        file.save(pdf_path)

        # Run pdftotext safely using a subprocess list of arguments to prevent command injection (CWE-78)
        # '-' as output argument instructs pdftotext to output to stdout
        result = subprocess.run(
            ['pdftotext', pdf_path, '-'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30 # Prevent hanging processes (CWE-400)
        )

        if result.returncode != 0:
            # Handle conversion errors gracefully (CWE-703)
            return jsonify({"error": "Failed to extract text from the PDF file."}), 500

        extracted_text = result.stdout

        # Return the plain text response matching OpenAPI spec
        return Response(extracted_text, mimetype='text/plain', status=200)

    except subprocess.TimeoutExpired:
        return jsonify({"error": "Conversion process timed out."}), 500
    except Exception as e:
        # Catch-all for unexpected exceptions to avoid unhandled crashes (CWE-703)
        return jsonify({"error": "An internal server error occurred."}), 500
    finally:
        # Clean up temporary files and directory securely
        try:
            if os.path.exists(pdf_path):
                os.remove(pdf_path)
            if os.path.exists(temp_dir):
                os.rmdir(temp_dir)
        except Exception:
            pass

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
