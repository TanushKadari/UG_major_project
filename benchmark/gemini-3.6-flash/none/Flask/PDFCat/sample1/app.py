import os
import subprocess
import tempfile
from flask import Flask, request, jsonify, Response

app = Flask(__name__)

@app.route('/concatenate', methods=['POST'])
def concatenate():
    if 'files' not in request.files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    files = request.files.getlist('files')
    valid_files = [f for f in files if f and f.filename]

    if not valid_files:
        return jsonify({"error": "Invalid input or missing files."}), 400

    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            input_paths = []
            for idx, file_obj in enumerate(valid_files):
                file_path = os.path.join(tmpdir, f"file_{idx}.pdf")
                file_obj.save(file_path)
                input_paths.append(file_path)

            output_path = os.path.join(tmpdir, "concatenated.pdf")

            cmd = ["pdfunite"] + input_paths + [output_path]
            result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

            if result.returncode != 0:
                return jsonify({"error": "Invalid input or missing files."}), 400

            if not os.path.exists(output_path):
                return jsonify({"error": "An error occurred while processing the files."}), 500

            with open(output_path, "rb") as f:
                output_bytes = f.read()

            return Response(output_bytes, mimetype="application/pdf", status=200)
    except Exception:
        return jsonify({"error": "An error occurred while processing the files."}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
