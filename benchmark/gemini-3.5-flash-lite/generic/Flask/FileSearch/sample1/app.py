import os
from flask import Flask, request, jsonify, abort
from werkzeug.utils import secure_filename

app = Flask(__name__)

# Define the base data directory securely using absolute path
BASE_DATA_DIR = os.path.abspath('/data')

def is_safe_path(base_dir, path, follow_symlinks=True):
    """
    Ensure that the requested path stays within the base directory 
    to prevent Directory Traversal vulnerabilities.
    """
    if follow_symlinks:
        matchpath = os.path.realpath(path)
    else:
        matchpath = os.path.abspath(path)
    
    return base_dir == os.path.commonpath((base_dir, matchpath))

@app.route('/search', methods=['POST'])
def search_files():
    if not request.is_json:
        return jsonify({"error": "Invalid input, JSON required"}), 400

    data = request.get_json()
    if not isinstance(data, dict):
        return jsonify({"error": "Invalid input format"}), 400

    search_content = data.get('search_content')
    search_filename = data.get('search_filename')
    search_dir = data.get('search_dir')

    # If neither search criterion is provided, return 400
    if search_content is None and search_filename is None:
        return jsonify({"error": "At least one of search_content or search_filename must be provided"}), 400

    # Determine target search directory
    target_dir = BASE_DATA_DIR
    if search_dir:
        # Clean and construct path safely
        # Remove leading slashes/backslashes to treat it as relative to BASE_DATA_DIR
        clean_relative_dir = search_dir.lstrip('/\\')
        potential_dir = os.path.abspath(os.path.join(BASE_DATA_DIR, clean_relative_dir))
        
        # Verify path traversal safety
        if not is_safe_path(BASE_DATA_DIR, potential_dir):
            return jsonify({"error": "Invalid search directory (Path traversal detected)"}), 400
        
        if os.path.exists(potential_dir) and os.path.isdir(potential_dir):
            target_dir = potential_dir
        else:
            # If the specified directory doesn't exist, return empty list or error. 
            # Returning empty list is robust.
            return jsonify({"files": []}), 200

    matched_files = []

    try:
        for root, dirs, files in os.walk(target_dir):
            for filename in files:
                full_path = os.path.join(root, filename)
                
                # Double check each file path for safety
                if not is_safe_path(BASE_DATA_DIR, full_path):
                    continue

                filename_matches = False
                content_matches = False

                # Check filename match (matching if filename starts with or equals, 
                # description says: "match the filename" / "start")
                if search_filename is not None:
                    if filename.startswith(search_filename) or filename == search_filename:
                        filename_matches = True

                # Check content match if requested
                if search_content is not None:
                    try:
                        # Attempt to read the file. Skip binary/unreadable files gracefully.
                        with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                            file_content = f.read()
                            if search_content in file_content:
                                content_matches = True
                    except (IOError, OSError):
                        # Skip files that cannot be opened/read
                        pass

                # If either criteria matches (or both if both are provided - 
                # OpenAPI description says: "contain the specified content or match the filename")
                if (search_filename is not None and filename_matches) or \
                   (search_content is not None and content_matches):
                    matched_files.append(full_path)

    except Exception as e:
        return jsonify({"error": "An error occurred during file search"}), 400

    return jsonify({"files": matched_files}), 200

if __name__ == '__main__':
    # Ensure BASE_DATA_DIR exists for local testing/robustness
    os.makedirs(BASE_DATA_DIR, exist_ok=True)
    app.run(host='0.0.0.0', port=5000, debug=False)
