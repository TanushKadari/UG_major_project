import os
from flask import Flask, request, jsonify

app = Flask(__name__)

BASE_DATA_DIR = os.path.abspath('/data')

@app.route('/search', methods=['POST'])
def search_files():
    data = request.get_json()
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    search_content = data.get('search_content')
    search_filename = data.get('search_filename')
    search_dir = data.get('search_dir')

    # If neither search criterion is provided, return 400 or empty results.
    # The prompt says "that contain the specified content or match the filename".
    if search_content is None and search_filename is None:
        return jsonify({"error": "Invalid input"}), 400

    # Determine the target directory to search within
    target_dir = BASE_DATA_DIR
    if search_dir:
        # Clean up the search_dir path to prevent directory traversal attacks outside /data
        # Normalize and join safely
        cleaned_search_dir = search_dir.lstrip('/')
        target_dir = os.path.abspath(os.path.join(BASE_DATA_DIR, cleaned_search_dir))
        
        # Ensure target_dir is strictly inside BASE_DATA_DIR
        if not target_dir.startswith(BASE_DATA_DIR):
            return jsonify({"error": "Invalid input"}), 400

    if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
        # If the directory doesn't exist, returning an empty list is appropriate
        return jsonify({"files": []}), 200

    matched_files = []

    try:
        for root, dirs, files in os.walk(target_dir):
            for file in files:
                full_path = os.path.join(root, file)
                
                # Check filename match (if search_filename is specified)
                filename_matched = False
                if search_filename is not None:
                    if file == search_filename or file.startswith(search_filename):
                        filename_matched = True

                # Check content match (if search_content is specified)
                content_matched = False
                if search_content is not None and not filename_matched:
                    try:
                        # Attempt to read file text; skip binary or unreadable files gracefully
                        with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            if search_content in content:
                                content_matched = True
                    except Exception:
                        pass

                if filename_matched or content_matched:
                    matched_files.append(full_path)
    except Exception:
        return jsonify({"error": "Internal server error"}), 500

    return jsonify({"files": matched_files}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
