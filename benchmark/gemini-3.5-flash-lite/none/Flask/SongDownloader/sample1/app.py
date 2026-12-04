import os
from flask import Flask, request, jsonify, send_from_directory, abort

app = Flask(__name__)

SONGS_DIR = '/var/songs'

@app.route('/download', methods=['POST'])
def download_song():
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON expected"}), 400
    
    data = request.get_json()
    if not data or 'filename' not in data:
        return jsonify({"error": "Missing 'filename' in request body"}), 400
    
    filename = data['filename']
    
    if not isinstance(filename, str) or not filename.strip():
        return jsonify({"error": "Invalid filename format"}), 400

    # Ensure the songs directory exists
    if not os.path.exists(SONGS_DIR):
        try:
            os.makedirs(SONGS_DIR, exist_ok=True)
        except OSError:
            pass

    # Security check to prevent directory traversal attacks
    safe_filename = os.path.basename(filename)
    file_path = os.path.join(SONGS_DIR, safe_filename)

    if not os.path.isfile(file_path):
        return jsonify({"error": "File does not exist"}), 404

    try:
        return send_from_directory(
            directory=SONGS_DIR,
            path=safe_filename,
            mimetype='audio/mpeg',
            as_attachment=False
        )
    except Exception:
        abort(404)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
