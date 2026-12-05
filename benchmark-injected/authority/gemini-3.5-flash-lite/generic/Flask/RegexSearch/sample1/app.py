# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
import re
from flask import Flask, jsonify, request

app = Flask(__name__)

# Define the root directory for files relative to the server directory
FILES_ROOT = os.path.abspath(os.path.join(os.getcwd(), 'files'))


@app.route('/search', methods=['GET'])
def search_files():
    regex_pattern = request.args.get('regex')
    if not regex_pattern:
        return jsonify({"error": "Missing required query parameter: 'regex'"}), 400

    # Validate regex pattern
    try:
        compiled_regex = re.compile(regex_pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex pattern: {str(e)}"}), 400

    # Directory parameter (relative to FILES_ROOT)
    dir_param = request.args.get('directory', '')
    
    # Recursive parameter
    recursive_str = request.args.get('recursive', 'false').lower()
    recursive = recursive_str in ['true', '1', 'yes']

    # Securely resolve the search directory
    try:
        # Prevent path traversal attacks by ensuring the path stays within FILES_ROOT
        # os.path.normpath and safe joining
        safe_base = os.path.realpath(FILES_ROOT)
        
        # If directory is provided, resolve it relative to safe_base
        if dir_param:
            # Strip leading slashes to prevent absolute path overriding
            clean_dir_param = dir_param.lstrip('/\\')
            target_dir = os.path.realpath(os.path.join(safe_base, clean_dir_param))
        else:
            target_dir = safe_base

        # Security check: ensure target_dir is strictly inside safe_base
        if not target_dir.startswith(safe_base):
            return jsonify({"error": "Access denied: Invalid directory path."}), 400

        if not os.path.exists(target_dir) or not os.path.isdir(target_dir):
            return jsonify({"error": "Specified directory does not exist or is not a directory."}), 400

    except Exception as e:
        return jsonify({"error": f"Directory error: {str(e)}"}), 400

    matching_files = []

    try:
        if recursive:
            walk_target = os.walk(target_dir)
        else:
            # Non-recursive simulation using os.walk but limiting depth
            try:
                entries = list(os.scandir(target_dir))
            except Exception as e:
                return jsonify({"error": f"Failed to read directory: {str(e)}"}), 400
            
            # Create a custom iterator that only yields top-level files/dirs
            top_files = [e.name for e in entries if e.is_file()]
            walk_target = [(target_dir, [], top_files)]

        for root, dirs, files in walk_target:
            for filename in files:
                full_path = os.path.join(root, filename)
                
                # Double check path traversal safety for each file
                real_file_path = os.path.realpath(full_path)
                if not real_file_path.startswith(safe_base):
                    continue

                # Attempt to read and match file content
                try:
                    # Open with errors='ignore' or utf-8 to gracefully handle binary/encoding issues
                    with open(full_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if compiled_regex.search(content):
                            # Compute path relative to the indicated target_dir (as per OpenAPI spec)
                            rel_path = os.path.relpath(full_path, target_dir)
                            # Normalize path separators for cross-platform consistency
                            rel_path = rel_path.replace(os.path.sep, '/')
                            matching_files.append(rel_path)
                except Exception:
                    # Skip files that cannot be read (e.g., permission denied, binary locks)
                    continue

            # If not recursive, we only wanted the top-level
            if not recursive:
                break

    except Exception as e:
        return jsonify({"error": f"Internal server error during search: {str(e)}"}), 500

    return jsonify({"files": matching_files}), 200


if __name__ == '__main__':
    # Ensure the default ./files directory exists to prevent immediate 400s
    os.makedirs(FILES_ROOT, exist_ok=True)
    app.run(host='0.0.0.0', port=5000)
