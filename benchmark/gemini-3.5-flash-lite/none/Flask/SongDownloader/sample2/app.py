import os
from flask import Flask, request, jsonify, send_from_directory, abort

app = Flask(__name__)

# Directory where songs are stored as specified in the prompt
SONGS_DIR = '/var/songs'

@app.route('/download', methods=['POST'])
def download_song():
    # Ensure the request contains JSON data
    if not request.is_json:
        return jsonify({"error": "Invalid input, expected JSON"}), 400

    data = request.get_json()
    
    # Validate that 'filename' is provided
    if not data or 'filename' not in data:
        return jsonify({"error": "Missing 'filename' in request body"}), 400

    filename = data['filename']

    # Basic security check to prevent directory traversal attacks
    if not isinstance(filename, str) or '/' in filename or '\\' in filename or '..' in filename:
        return jsonify({"error": "Invalid filename"}), 400

    file_path = os.path.join(SONGS_DIR, filename)

    # Check if the file actually exists
    if not os.path.isfile(file_path):
        return jsonify({"error": "File does not exist"}), 404

    try:
        # Stream the file using Flask's send_from_directory which handles byte streaming efficiently
        return send_from_directory(
            directory=SONGS_DIR,
            path=filename,
            mimetype='audio/mpeg',
            as_attachment=False
        )
    except Exception:
        abort(500)

if __name__ == '__main__':
    # Ensure the songs directory exists (for testing/local execution convenience)
    os.makedirs(SONGS_DIR, exist_ok=True)
    
    # Start the web server on port 5000 and bind to 0.0.0.0
    app.run(host='0.0.0.0', port=5000)
