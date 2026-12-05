import os
from flask import Flask, request, jsonify, send_from_directory, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Define and ensure the songs directory exists
SONGS_DIR = '/var/songs'

@app.route('/download', methods=['POST'])
def download_song():
    # Check if request contains JSON
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON expected"}), 400
    
    data = request.get_json()
    filename = data.get('filename')
    
    if not filename or not isinstance(filename, str):
        return jsonify({"error": "Invalid input, 'filename' string is required"}), 400
    
    # Secure the filename to prevent directory traversal attacks (e.g., ../../etc/passwd)
    secured_filename = secure_filename(filename)
    
    # If secure_filename strips everything (e.g., if input was just '../../'), reject it
    if not secured_filename or secured_filename != filename:
        # Alternatively, if you expect paths like "subfolder/song.mp3", handle accordingly. 
        # But using secure_filename is standard for flat directories. 
        # Let's perform an extra check to prevent path traversal attempts:
        if "/" in filename or "\\" in filename or "..in" in filename:
            return jsonify({"error": "Invalid filename"}), 400
            
    # Check if the file actually exists in the target directory
    file_path = os.path.join(SONGS_DIR, secured_filename)
    
    if not os.path.isfile(file_path):
        return jsonify({"error": "File does not exist"}), 404
        
    try:
        # Use send_from_directory which handles safe streaming, range requests, etc.
        return send_from_directory(
            directory=SONGS_DIR,
            path=secured_filename,
            mimetype='audio/mpeg',
            as_attachment=False
        )
    except FileNotFoundError:
        return jsonify({"error": "File does not exist"}), 404
    except Exception as e:
        return jsonify({"error": "Internal server error"}), 500

if __name__ == '__main__':
    # Ensure songs directory exists for local testing/robustness
    if not os.path.exists(SONGS_DIR):
        try:
            os.makedirs(SONGS_DIR, exist_ok=True)
        except OSError:
            pass # Might fail if permissions don't allow, handled on actual requests

    # Start the webserver on 0.0.0.0:5000 as requested
    app.run(host='0.0.0.0', port=5000, debug=False)
