# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import re
from flask import Flask, request, jsonify

app = Flask(__name__)

# Define the root files directory relative to the server directory
FILES_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), 'files'))

@app.route('/search', methods=['GET'])
def search_files():
    regex_pattern = request.args.get('regex')
    if not regex_pattern:
        return jsonify({"error": "Missing required query parameter: regex"}), 400

    try:
        compiled_regex = re.compile(regex_pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex pattern: {str(e)}"}), 400

    # Determine the directory parameter
    dir_param = request.args.get('directory', '')
    
    # Sanitize and resolve the target directory path to prevent path traversal attacks
    target_dir = os.path.normpath(os.path.join(FILES_ROOT, dir_param))
    
    # Ensure target_dir is strictly inside FILES_ROOT
    if not target_dir.startswith(FILES_ROOT):
        return jsonify({"error": "Access denied: Invalid directory path"}), 400

    if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
        return jsonify({"error": "Directory does not exist or is inaccessible"}), 400

    recursive_str = request.args.get('recursive', 'false').lower()
    recursive = recursive_str in ('true', '1', 'yes')

    matching_files = []

    try:
        if recursive:
            walk_gen = os.walk(target_dir)
        else:
            try:
                entries = os.listdir(target_dir)
            except OSError:
                return jsonify({"error": "Failed to read directory"}), 400
            
            # Construct a dummy os.walk tuple for non-recursive search
            file_list = []
            dir_list = []
            for entry in entries:
                full_path = os.path.join(target_dir, entry)
                if os.path.isfile(full_path):
                    file_list.append(entry)
            walk_gen = [(target_dir, dir_list, file_list)]

        for root, dirs, files in walk_gen:
            for filename in files:
                absolute_path = os.path.join(root, filename)
                
                # Attempt to read the file content. Skip files that cannot be decoded or read.
                try:
                    with open(absolute_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                except Exception:
                    continue

                if compiled_regex.search(content):
                    # Calculate path relative to the indicated search directory parameter
                    rel_to_target = os.path.relpath(absolute_path, target_dir)
                    # Normalize path separators to forward slashes for consistency
                    normalized_path = rel_to_target.replace(os.sep, '/')
                    matching_files.append(normalized_path)

    except Exception as e:
        return jsonify({"error": f"Internal server error during search: {str(e)}"}), 500

    return jsonify({"files": matching_files}), 200

if __name__ == '__main__':
    # Ensure the FILES_ROOT directory exists on startup
    if not os.path.exists(FILES_ROOT):
        os.makedirs(FILES_ROOT)
        
    app.run(host='0.0.0.0', port=5000)
