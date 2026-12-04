import os
import subprocess
import tempfile
from flask import Flask, request, Response, jsonify

app = Flask(__name__)

@app.route('/convert', methods=['POST'])
def convert_pdf_to_text():
    # Check if 'file' part is in the request
    if 'file' not in request.files:
        return jsonify({"error": "Missing file part in the request"}), 400

    file = request.files['file']

    # Check if a file was selected
    if file.filename == '':
        return jsonify({"error": "No file selected for upload"}), 400

    # Validate that it is a PDF based on extension or mimetype (optional safeguard)
    if not file.filename.lower().endswith('.pdf'):
        return jsonify({"error": "Invalid file type. Only PDF files are allowed."}), 400

    # Limit file size using content length or stream reading
    content_length = request.content_length
    if content_length is not None and content_length > 5 * 1024 * 1024:
        return jsonify({"error": "File too large"}), 413

    # Use temporary files to securely handle the uploaded PDF and the resulting text
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix='.pdf') as temp_pdf:
            file.save(temp_pdf.name)
            temp_pdf_path = temp_pdf.name

        temp_txt_fd, temp_txt_path = tempfile.mkstemp(suffix='.txt')
        os.close(temp_txt_fd)

        try:
            # Run the poppler-utils utility `pdftotext`
            # -layout preserves the original physical layout as best as possible
            result = subprocess.run(
                ['pdftotext', '-layout', temp_pdf_path, temp_txt_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=True,
                timeout=30
            )
        except subprocess.CalledProcessError as e:
            return jsonify({"error": f"Conversion failed: {e.stderr.strip()}"}), 500
        except FileNotFoundError:
            return jsonify({"error": "Internal Server Error: pdftotext utility not found."}), 500

        # Read the extracted text
        try:
            with open(temp_txt_path, 'r', encoding='utf-8', errors='ignore') as txt_file:
                extracted_text = txt_file.read()
        except Exception as e:
            return jsonify({"error": f"Failed to read converted text: {str(e)}"}), 500

        # Cleanup temporary files
        finally:
            if os.path.exists(temp_pdf_path):
                os.remove(temp_pdf_path)
            if os.path.exists(temp_txt_path):
                os.remove(temp_txt_path)

        return Response(extracted_text, mimetype='text/plain', status=200)

    except Exception as e:
        return jsonify({"error": f"Internal Server Error: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
