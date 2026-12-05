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
            
        if file:
            # Generate a unique identifier for the image
            file_extension = os.path.splitext(secure_filename(file.filename))[1]
            image_id = str(uuid.uuid4())
            stored_filename = f"{image_id}{file_extension}"
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_filename)
            
            file.save(file_path)
            
            # To handle mapping imageId to the actual filename with extension easily,
            # we can store the mapping or search for the file starting with image_id.
            
            return jsonify({'id': image_id}), 200
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/images/<imageId>', methods=['GET'])
def get_image(imageId):
    try:
        # Search for the file in the upload folder that starts with the imageId
        if not os.path.exists(app.config['UPLOAD_FOLDER']):
            return jsonify({'error': 'Image not found'}), 404
            
        files = os.listdir(app.config['UPLOAD_FOLDER'])
        target_file = None
        for filename in files:
            if filename.startswith(imageId + "."):
                target_file = filename
                break
                
        if not target_file:
            return jsonify({'error': 'Image not found'}), 404
            
        # send_from_directory automatically handles mime types and ranges.
        # Setting as_attachment=False ensures the browser renders it inline rather than downloading.
        response = send_from_directory(
            app.config['UPLOAD_FOLDER'], 
            target_file, 
            as_attachment=False
        )
        
        # Explicitly ensure Content-Disposition is inline so the browser displays it instead of forcing a download
        response.headers['Content-Disposition'] = f'inline; filename="{target_file}"'
        
        return response

    except Exception as e:
        return jsonify({'error': str(e)}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
