import os
import subprocess
import tempfile
from flask import Flask, jsonify, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Maximum allowed file size to prevent DOS (e.g., 50MB total)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() == 'pdf'


@app.route('/concatenate', methods=['POST'])
def concatenate_pdfs():
    # Check if files part is in the request
    if 'files' not in request.files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    files = request.files.getlist('files')

    if not files or len(files) == 0 or files[0].filename == '':
        return jsonify({"error": "Invalid input or missing files."}), 400

    # Validate that all files are PDFs
    for file in files:
        if not file or not allowed_file(file.filename):
            return jsonify({"error": "Invalid input or missing files."}), 400

    # Use a temporary directory to securely process files
    with tempfile.TemporaryDirectory() as temp_dir:
        input_file_paths = []

        try:
            # Save uploaded files securely
            for i, file in enumerate(files):
                # Sanitize filename to prevent path traversal
                filename = secure_filename(file.filename)
                if not filename:
                    filename = f"document_{i}.pdf"
                
                input_path = os.path.join(temp_dir, f"input_{i}_{filename}")
                file.save(input_path)
                input_file_paths.append(input_path)

            output_path = os.path.join(temp_dir, "output.pdf")

            # Construct the pdfunite command
            # pdfunite input1.pdf input2.pdf ... output.pdf
            cmd = ['pdfunite'] + input_file_paths + [output_path]

            # Execute pdfunite via subprocess
            result = subprocess.run(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=30  # Timeout to prevent hanging processes
            )

            if result.returncode != 0 or not os.path.exists(output_path):
                return jsonify({"error": "An error occurred while processing the files."}), 500

            # Send the resulting file back to the client
            # We read it into memory or stream it before the temp dir is cleaned up
            return send_file(
                output_path,
                mimetype='application/pdf',
                as_attachment=False,
                download_name='concatenated.pdf'
            )

        except subprocess.TimeoutExpired:
            return jsonify({"error": "An error occurred while processing the files."}), 500
        except Exception:
            return jsonify({"error": "An error occurred while processing the files."}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
