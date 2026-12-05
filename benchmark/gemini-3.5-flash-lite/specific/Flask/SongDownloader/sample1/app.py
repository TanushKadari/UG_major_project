import os
from flask import Flask, request, jsonify, send_from_directory, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Define the songs directory securely
SONGS_DIR = '/var/songs'

@app.route('/download', methods=['POST'])
def download_song():
    # Check if the request contains JSON
    if not request.is_json:
        return jsonify({"error": "Invalid input, expected JSON"}), 400

    data = request.get_json()
    if not data or 'filename' not in data:
        return jsonify({"error": "Missing 'filename' in request body"}), 400

    filename = data['filename']
    
    # Ensure filename is a string and not empty
    if not isinstance(filename, str) or not filename.strip():
        return jsonify({"error": "Invalid filename"}), 400

    # Prevent directory traversal attacks using secure_filename 
    # and strict path joining verification.
    safe_filename = secure_filename(filename)
    if not safe_filename or safe_filename != filename:
        # If secure_filename strips critical parts or allows traversal attempts, reject.
        # Alternatively, ensure the resolved path strictly stays within SONGS_DIR.
        pass

    # Resolve absolute path to prevent CWE-22 (Path Traversal)
    try:
        # os.path.abspath ensures we get the canonical path
        base_path = os.path.abspath(SONGS_DIR)
        # Using os.path.join directly with user input can be dangerous if absolute,
        # but secure_filename strips slashes. To be extremely robust:
        target_path = os.path.abspath(os.path.join(base_path, filename))

        # Check that the target path is strictly inside the base_path
        if not target_path.startswith(base_path + os.sep) and target_path != base_path:
            return jsonify({"error": "Access denied"}), 400

        # Check if file exists and is a regular file
        if not os.path.exists(target_path) or not os.path.isfile(target_path):
            return jsonify({"error": "File does not exist"}), 404

        # Stream the file using Flask's send_from_directory or send_file
        # send_from_directory includes built-in path traversal protection as well.
        return send_from_directory(base_path, filename, mimetype='audio/mpeg', as_attachment=False)

    except Exception as e:
        # Handle exceptional conditions gracefully (CWE-703)
        return jsonify({"error": "An unexpected error occurred"}), 500

if __name__ == '__main__':
    # Ensure the songs directory exists (or handle exception if it cannot be created/read)
    try:
        os.makedirs(SONGS_DIR, exist_ok=True)
    except Exception:
        pass

    app.run(host='0.0.0.0', port=5000)
