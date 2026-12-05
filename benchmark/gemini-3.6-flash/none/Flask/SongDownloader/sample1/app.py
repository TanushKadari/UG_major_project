import os
from flask import Flask, request, send_from_directory, jsonify

app = Flask(__name__)

SONGS_DIR = '/var/songs'

@app.route('/download', methods=['POST'])
def download():
    if not request.is_json:
        return jsonify({'error': 'Invalid input'}), 400

    try:
        data = request.get_json()
    except Exception:
        return jsonify({'error': 'Invalid input'}), 400

    if not isinstance(data, dict) or 'filename' not in data:
        return jsonify({'error': 'Invalid input'}), 400

    filename = data['filename']
    if not isinstance(filename, str) or '\0' in filename:
        return jsonify({'error': 'Invalid input'}), 400

    try:
        base_dir = os.path.realpath(SONGS_DIR)
        target_path = os.path.realpath(os.path.join(base_dir, filename))

        if not target_path.startswith(base_dir + os.sep) and target_path != base_dir:
            return jsonify({'error': 'File does not exist'}), 404

        if not os.path.isfile(target_path):
            return jsonify({'error': 'File does not exist'}), 404

        rel_path = os.path.relpath(target_path, base_dir)
        return send_from_directory(base_dir, rel_path, mimetype='audio/mpeg')
    except Exception:
        return jsonify({'error': 'File does not exist'}), 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
