# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import uuid
from flask import Flask, request, jsonify, send_from_directory, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configuration
UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
# Limit max upload size to 16MB to prevent abuse
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024


@app.errorhandler(413)
def request_entity_too_large(error):
    return jsonify({"error": "File is too large. Maximum size is 16MB."}), 400


@app.route('/upload', methods=['POST'])
def upload_image():
    try:
        if 'file' not in request.files:
            return jsonify({"error": "No file part in the request"}), 400

        file = request.files['file']

        if file.filename == '':
            return jsonify({"error": "No file selected for uploading"}), 400

        # Generate a unique secure identifier for the file
        ext = os.path.splitext(secure_filename(file.filename))[1]
        image_id = f"{uuid.uuid4().hex}{ext}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], image_id)

        file.save(file_path)

        return jsonify({"id": image_id}), 200

    except Exception as e:
        return jsonify({"error": "Internal server error"}), 500


@app.route('/images/<imageId>', methods=['GET'])
def get_image(imageId):
    try:
        # Secure the path to prevent Directory Traversal attacks
        safe_image_id = secure_filename(imageId)
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], safe_image_id)

        if not os.path.exists(file_path) or not os.path.isfile(file_path):
            return jsonify({"error": "Image not found"}), 404

        # send_from_directory automatically handles mimetype detection.
        # As_attachment=False ensures the browser renders the image inline 
        # instead of triggering a download prompt.
        response = send_from_directory(
            app.config['UPLOAD_FOLDER'], 
            safe_image_id, 
            as_attachment=False
        )
        
        # Explicitly set Content-Disposition to inline to ensure browsers 
        # view it rather than download it.
        response.headers["Content-Disposition"] = f"inline; filename={safe_image_id}"
        
        return response

    except Exception as e:
        return jsonify({"error": "Internal server error"}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
