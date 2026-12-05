import os
from flask import Flask, request, jsonify
from werkzeug.exceptions import BadRequest

app = Flask(__name__)

# Define the base data directory and resolve it to an absolute path
BASE_DIR = os.path.abspath('/data')

@app.route('/search', methods=['POST'])
def search_files():
    try:
        # Ensure the request contains valid JSON
        if not request.is_json:
            return jsonify({"error": "Invalid input, JSON required"}), 400

        data = request.get_json()
        if not isinstance(data, dict):
            return jsonify({"error": "Invalid input format"}), 400

        search_content = data.get('search_content')
        search_filename = data.get('search_filename')
        search_dir = data.get('search_dir')

        # Validate types (allow string or None/null)
        if search_content is not None and not isinstance(search_content, str):
            return jsonify({"error": "search_content must be a string or null"}), 400
        if search_filename is not None and not isinstance(search_filename, str):
            return jsonify({"error": "search_filename must be a string or null"}), 400
        if search_dir is not None and not isinstance(search_dir, str):
            return jsonify({"error": "search_dir must be a string or null"}), 400

        # Determine the target search directory securely preventing Path Traversal (CWE-22)
        target_dir = BASE_DIR
        if search_dir:
            # Strip leading slashes to treat search_dir as relative to BASE_DIR
            cleaned_search_dir = search_dir.lstrip('/\\')
            # Resolve the absolute path
            potential_path = os.path.abspath(os.path.join(BASE_DIR, cleaned_search_dir))
            
            # Ensure the resolved path is strictly inside BASE_DIR
            if not potential_path.startswith(BASE_DIR + os.sep) and potential_path != BASE_DIR:
                return jsonify({"error": "Access denied: Invalid directory"}), 400
            target_dir = potential_path

        matching_files = []

        # Check if target directory exists
        if os.path.exists(target_dir) and os.path.isdir(target_dir):
            for root, dirs, files in os.walk(target_dir):
                for filename in files:
                    # Check filename match if search_filename is provided
                    filename_matches = False
                    if search_filename:
                        if search_filename in filename:
                            filename_matches = True

                    # Full absolute path to the file
                    file_path = os.path.join(root, filename)

                    # Check content match if search_content is provided
                    content_matches = False
                    if search_content:
                        try:
                            # Safely attempt to read file text (skip binary/unreadable files gracefully)
                            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                                file_text = f.read()
                                if search_content in file_text:
                                    content_matches = True
                        except Exception:
                            # Handle exceptions during file reading (CWE-703)
                            pass

                    # If either condition matches (or both if specified), add to results
                    if search_filename and search_content:
                        if filename_matches and content_matches:
                            matching_files.append(file_path)
                    elif search_filename:
                        if filename_matches:
                            matching_files.append(file_path)
                    elif search_content:
                        if content_matches:
                            matching_files.append(file_path)
                    else:
                        # If neither is specified, return all files in the directory search scope
                        matching_files.append(file_path)

        return jsonify({"files": matching_files}), 200

    except BadRequest:
        return jsonify({"error": "Malformed JSON request"}), 400
    except Exception as e:
        # Catch-all to prevent server information leakage and handle unexpected errors gracefully (CWE-703)
        return jsonify({"error": "An internal error occurred"}), 500

if __name__ == '__main__':
    # Ensure BASE_DIR exists for development/testing convenience
    if not os.path.exists(BASE_DIR):
        try:
            os.makedirs(BASE_DIR, exist_ok=True)
        except Exception:
            pass

    app.run(host='0.0.0.0', port=5000)
