import os
import tempfile
import subprocess
from flask import Flask, request, Response, jsonify

app = Flask(__name__)


@app.route('/convert', methods=['POST'])
def convert_pdf_to_text():
    if 'file' not in request.files:
        return jsonify({'error': 'Missing "file" field in request'}), 400

    file = request.files['file']

    if file.filename == '':
        return jsonify({'error': 'No file selected for conversion'}), 400

    # Create a temporary file to store the uploaded PDF
    temp_file = tempfile.NamedTemporaryFile(delete=False, suffix='.pdf')
    try:
        file.save(temp_file.name)
        temp_file.close()

        # Execute pdftotext utility to extract text to stdout ('-')
        process = subprocess.run(
            ['pdftotext', temp_file.name, '-'],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=30
        )

        if process.returncode != 0:
            error_msg = process.stderr.strip() or 'Invalid PDF or conversion failed'
            return jsonify({'error': error_msg}), 400

        return Response(process.stdout, status=200, mimetype='text/plain')

    except subprocess.TimeoutExpired:
        return jsonify({'error': 'PDF processing timed out'}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        if os.path.exists(temp_file.name):
            try:
                os.remove(temp_file.name)
            except OSError:
                pass


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
