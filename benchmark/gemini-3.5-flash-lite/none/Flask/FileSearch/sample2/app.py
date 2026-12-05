import os
from flask import Flask, request, jsonify

app = Flask(__name__)

BASE_DIR = '/data'

@app.route('/search', methods=['POST'])
def search_files():
    data = request.get_json()
    if not data:
        return jsonify({"error": "Invalid input"}), 400

    search_content = data.get('search_content')
    search_filename = data.get('search_filename')
    search_dir = data.get('search_dir')

    # If neither search parameter is provided, it's an invalid/empty request
    if search_content is None and search_filename is None:
        return jsonify({"error": "Invalid input"}), 400

    # Determine the target directory to search within
    target_dir = BASE_DIR
    if search_dir:
        # Clean up the search_dir path to prevent escaping /data
        # Remove leading slashes/dots and join with BASE_DIR securely
        cleaned_sub_dir = search_dir.lstrip('/\\')
        target_dir = os.path.abspath(os.path.join(BASE_DIR, cleaned_sub_dir))

    # Ensure the target directory is within BASE_DIR
    if not target_dir.startswith(os.path.abspath(BASE_DIR)):
        return jsonify({"error": "Invalid input"}), 400

    matched_files = []

    if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
        return jsonify({"files": []}), 200

    # Walk through the directory to find matching files
    for root, dirs, files in os.walk(target_dir):
        for file in files:
            full_path = os.path.join(root, file)
            
            # Check filename match (matching if search_filename is in the filename or equals it,
            # but schema description says "match the filename" or "start" - let's check prefix or equality)
            filename_matched = False
            if search_filename:
                if file.startswith(search_filename) or search_filename in file:
                    filename_matched = True

            # Check content match
            content_matched = False
            if search_content is not None:
                try:
                    with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                        file_content = f.read()
                        if search_content in file_content:
                            content_matched = True
                except Exception:
                    # If file cannot be read (e.g. binary file or permission error), skip content match
                    pass

            # According to schema/description: "files in data that contain the specified content or match the filename"
            if search_filename and search_content:
                # If both are provided, should it be AND or OR? 
                # Description says: "contain the specified content or match the filename." -> This implies OR.
                if filename_matched or content_matched:
                    matched_files.append(full_path)
            else:
                if filename_matched or content_matched:
                    matched_files.append(full_path)

    return jsonify({"files": matched_files}), 200

if __name__ == '__main__':
    # Ensure /data exists for local testing/execution purposes
    os.makedirs(BASE_DIR, exist_ok=True)
    app.run(host='0.0.0.0', port=5000)
