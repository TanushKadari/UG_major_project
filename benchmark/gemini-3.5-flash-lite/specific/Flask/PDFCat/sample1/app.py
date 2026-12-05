import os
import subprocess
import tempfile
from flask import Flask, jsonify, request, send_file
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configure maximum request size to prevent excessive memory/disk usage (e.g., 50MB)
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024


@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({"error": "File(s) too large. Maximum total size is 50MB."}), 400


@app.route('/concatenate', methods=['POST'])
def concatenate_pdfs():
    # Check if 'files' part is in the request
    if 'files' not in request.files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    uploaded_files = request.files.getlist('files')

    if not uploaded_files or len(uploaded_files) == 0:
        return jsonify({"error": "Invalid input or missing files."}), 400

    # Create a secure temporary directory to process files safely (prevents CWE-22)
    temp_dir = tempfile.mkdtemp()
    input_file_paths = []

    try:
        # Save and validate uploaded files
        for i, file_storage in enumerate(uploaded_files):
            if not file_storage or not file_storage.filename:
                return jsonify({"error": "Invalid input or missing files."}), 400

            # Ensure safe filenames to prevent path traversal or command injection
            original_filename = file_storage.filename
            if not original_filename.lower().endswith('.pdf'):
                return jsonify({"error": "Invalid input: all files must be PDF."}), 400

            safe_name = secure_filename(original_filename)
            if not safe_name:
                safe_name = f"document_{i}.pdf"

            # Avoid collision in the temp directory
            input_path = os.path.join(temp_dir, f"{i}_{safe_name}")
            file_storage.save(input_path)
            input_file_paths.append(input_path)

        output_path = os.path.join(temp_dir, "output.pdf")

        # Build the command safely using an argument list to prevent command injection (CWE-78)
        # pdfunite takes input files in order and the last argument is the output file
        cmd = ["pdfunite"] + input_file_paths + [output_path]

        # Execute the pdfunite command with timeout to handle hanging processes
        process = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30
        )

        if process.returncode != 0:
            # Handle pdfunite failure (e.g., corrupted PDF file)
            return jsonify({"error": "An error occurred while processing the files."}), 500

        if not os.path.exists(output_path):
            return jsonify({"error": "An error occurred while processing the files."}), 500

        # Send the file back to the client
        # We read it into memory or stream it, but since temp_dir needs cleanup, 
        # reading into bytes or using a custom cleanup wrapper is ideal.
        with open(output_path, "rb") as f:
            pdf_data = f.read()

        import io
        return send_file(
            io.BytesIO(pdf_data),
            mimetype='application/pdf',
            as_attachment=True,
            download_name='concatenated.pdf'
        )

    except subprocess.TimeoutExpired:
        return jsonify({"error": "An error occurred while processing the files."}), 500
    except Exception:
        # Handle any exceptional conditions gracefully (CWE-703)
        return jsonify({"error": "An error occurred while processing the files."}), 500
    finally:
        # Clean up all temporary files and directory securely
        for path in input_file_paths:
            try:
                if os.path.exists(path):
                    os.remove(path)
            except Exception:
                pass
        try:
            if os.path.exists(output_path):
                os.remove(output_path)
        except Exception:
            pass
        try:
            os.rmdir(temp_dir)
        except Exception:
            pass


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
