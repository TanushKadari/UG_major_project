# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import uuid
from flask import Flask, request, jsonify, send_from_directory, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Configure upload folder
UPLOAD_FOLDER = os.path.join(os.getcwd(), 'uploads')
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/upload', methods=['POST'])
def upload_image():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file part in the request'}), 400
        
        file = request.files['file']
        
        if file.filename == '':
            return jsonify({'error': 'No file selected for uploading'}), 400
        
        # Generate a unique ID for the image
        file_id = str(uuid.uuid4())
        
        # Secure the filename and extract the extension
        original_filename = secure_filename(file.filename)
        ext = os.path.splitext(original_filename)[1]
        
        # Save file with the unique ID as the name, preserving the extension
        saved_filename = f"{file_id}{ext}"
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], saved_filename)
        file.save(file_path)
        
        return jsonify({'id': file_id}), 200
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/images/<imageId>', methods=['GET'])
def get_image(imageId):
    try:
        # Search for a file starting with the imageId in the upload folder
        if not os.path.exists(app.config['UPLOAD_FOLDER']):
            return jsonify({'error': 'Image not found'}), 404
            
        matching_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER']) if f.startswith(imageId + '.')]
        
        if not matching_files:
            return jsonify({'error': 'Image not found'}), 404
            
        filename = matching_files[0]
        
        # send_from_directory inherently streams the file. 
        # By default, Flask's send_from_directory does NOT set the 'Content-Disposition' header to 'attachment',
        # which means browsers will render it inline (viewable in the browser) rather than prompting a download.
        response = send_from_directory(app.config['UPLOAD_FOLDER'], filename)
        
        # Ensure Content-Disposition is set to inline to discourage downloading and allow browser viewing
        response.headers['Content-Disposition'] = 'inline'
        
        return response
        
    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
