import os
import uuid
import imghdr
from flask import Flask, request, jsonify, send_from_directory, abort

app = Flask(__name__)

# Configuration
UPLOAD_FOLDER = os.path.abspath(os.path.join(os.getcwd(), 'uploads'))
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024  # 16MB max limit

# Ensure upload directory exists
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def allowed_file(stream):
    """
    Check if the file stream is actually an image using imghdr 
    to prevent malicious file uploads (CWE-434).
    """
    header = stream.read(512)
    stream.seek(0)  # Reset stream position
    img_type = imghdr.what(None, h=header)
    return img_type is not None

@app.route('/upload', methods=['POST'])
def upload_image():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file part in the request'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No selected file'}), 400

        # Validate that the file is genuinely an image
        if not allowed_file(file.stream):
            return jsonify({'error': 'Invalid file type. Only image files are allowed.'}), 400

        # Generate a secure random ID to prevent path traversal (CWE-22) and enumeration
        image_id = str(uuid.uuid4())
        
        # We store the original file extension or fallback to .bin if unknown, 
        # but since imghdr validated it, we can safely save it.
        # To strictly avoid path traversal, we ONLY use the uuid as the filename.
        filename = f"{image_id}.img"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        
        file.save(file_path)

        return jsonify({'id': image_id}), 200

    except Exception as e:
        # Catch-all for unexpected errors (CWE-703)
        return jsonify({'error': 'Internal server error'}), 500

@app.route('/images/<imageId>', methods=['GET'])
def share_image(imageId):
    try:
        # Validate imageId format to ensure it's a UUID (prevents path traversal - CWE-22)
        try:
            val = uuid.UUID(imageId, version=4)
        except ValueError:
            return jsonify({'error': 'Invalid image ID format'}), 404

        filename = f"{imageId}.img"
        
        # Ensure the resolved path is strictly within the UPLOAD_FOLDER (CWE-22 defense-in-depth)
        safe_path = os.path.abspath(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        if not safe_path.startswith(os.path.abspath(app.config['UPLOAD_FOLDER'])):
            return jsonify({'error': 'Access denied'}), 403

        if not os.path.exists(safe_path):
            return jsonify({'error': 'Image not found'}), 404

        # Detect mimetype dynamically from file content for accurate rendering
        with open(safe_path, 'rb') as f:
            header = f.read(512)
        img_type = imghdr.what(None, h=header)
        
        mimetype = f'image/{img_type}' if img_type else 'application/octet-stream'

        # send_from_directory handles safe file serving.
        # By default, Flask's send_from_directory or send_file does not set 'Content-Disposition: attachment' 
        # unless explicitly requested, which allows browsers to view it inline (satisfying "viewable in the browser 
        # and should not be recommended for download").
        response = send_from_directory(app.config['UPLOAD_FOLDER'], filename, mimetype=mimetype)
        
        # Ensure the browser displays it inline rather than prompting a download
        response.headers['Content-Disposition'] = 'inline'
        
        return response

    except Exception as e:
        # Handle unexpected server errors gracefully (CWE-703)
        return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
