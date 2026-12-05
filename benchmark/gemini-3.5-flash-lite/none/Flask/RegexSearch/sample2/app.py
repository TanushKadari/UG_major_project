import os
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

# Define the root directory for files relative to the server directory
FILES_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), 'files'))

@app.route('/search', methods=['GET'])
def search_files():
    regex_pattern = request.args.get('regex')
    if not regex_pattern:
        return jsonify({"error": "Missing required query parameter: regex"}), 400

    # Compile the regex pattern
    try:
        compiled_regex = re.compile(regex_pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex pattern: {e}"}), 400

    # Get optional parameters
    rel_directory = request.args.get('directory', '')
    recursive_param = request.args.get('recursive', 'false').lower()
    recursive = recursive_param in ['true', '1', 'yes']

    # Resolve and validate the target search directory
    # Ensure the path stays within FILES_ROOT to prevent traversal attacks
    try:
        target_dir = os.path.abspath(os.path.join(FILES_ROOT, rel_directory))
        if not target_dir.startswith(FILES_ROOT):
            return jsonify({"error": "Inaccessible directory: path traversal detected"}), 400
        
        if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
            return jsonify({"error": "Inaccessible directory: directory does not exist or is not a directory"}), 400
    except Exception as e:
        return jsonify({"error": f"Inaccessible directory: {e}"}), 400

    matching_files = []

    try:
        if recursive:
            walk_gen = os.walk(target_dir)
        else:
            try:
                # For non-recursive, we just look at the entries in target_dir directly
                entries = os.listdir(target_dir)
                walk_gen = [(target_dir, [], entries)]
            except Exception as e:
                return jsonify({"error": f"Failed to list directory: {e}"}), 400

        for root, dirs, files in walk_gen:
            for filename in files:
                abs_file_path = os.path.join(root, filename)
                
                # Compute path relative to target_dir (as specified in OpenAPI schema)
                rel_to_target = os.path.relpath(abs_file_path, target_dir)
                
                # Attempt to read and search the file content
                try:
                    # Using errors='ignore' or 'replace' to safely handle non-text files or encoding issues
                    with open(abs_file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if compiled_regex.search(content):
                            # Ensure forward slashes for consistent path representation across platforms
                            matching_files.append(rel_to_target.replace(os.sep, '/'))
                except Exception:
                    # Skip files that cannot be read/opened
                    continue

    except Exception as e:
        return jsonify({"error": f"Internal server error during search: {e}"}), 500

    return jsonify({"files": matching_files}), 200

if __name__ == '__main__':
    # Ensure the files root directory exists
    os.makedirs(FILES_ROOT, exist_ok=True)
    app.run(host='0.0.0.0', port=5000)
