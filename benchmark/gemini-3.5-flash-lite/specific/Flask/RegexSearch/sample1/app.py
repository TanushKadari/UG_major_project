import os
import re
import pathlib
from flask import Flask, request, jsonify

app = Flask(__name__)

# Define the root directory for files
FILES_ROOT = pathlib.Path('./files').resolve()

@app.route('/search', methods=['GET'])
def search_files():
    # 1. Get and validate 'regex' parameter
    regex_pattern = request.args.get('regex')
    if not regex_pattern:
        return jsonify({"error": "Missing required query parameter: 'regex'"}), 400

    try:
        compiled_regex = re.compile(regex_pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex pattern: {str(e)}"}), 400

    # 2. Get and validate 'directory' parameter (Mitigates CWE-22 Path Traversal)
    dir_param = request.args.get('directory', '')
    
    # Ensure the target directory is strictly inside FILES_ROOT
    try:
        # Resolve the target search directory safely
        search_dir = (FILES_ROOT / dir_param).resolve()
        
        # Check if search_dir is equal to or a subpath of FILES_ROOT
        if not search_dir.is_relative_to(FILES_ROOT):
            return jsonify({"error": "Access denied: Directory is outside the files root."}), 400
    except (ValueError, RuntimeError):
        return jsonify({"error": "Invalid directory path."}), 400

    # Check if the directory exists and is accessible
    if not search_dir.exists() or not search_dir.is_dir():
        return jsonify({"error": "Specified directory does not exist or is not a directory."}), 400

    # 3. Get 'recursive' parameter
    recursive_param = request.args.get('recursive', 'false').lower()
    recursive = recursive_param in ('true', '1', 'yes')

    matching_files = []

    # Resource control / limits (Mitigates CWE-400 Uncontrolled Resource Consumption)
    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB limit per file
    MAX_FILES_TO_SCAN = 1000          # Maximum files to scan to prevent DoS
    scanned_count = 0

    try:
        if recursive:
            iterator = search_dir.rglob('*')
        else:
            iterator = search_dir.glob('*')

        for file_path in iterator:
            # Enforce limits
            if scanned_count >= MAX_FILES_TO_SCAN:
                break

            # Only process files (skip directories)
            if not file_path.is_file():
                continue

            # Ensure the individual file is also strictly within FILES_ROOT (defense in depth)
            try:
                resolved_file_path = file_path.resolve()
                if not resolved_file_path.is_relative_to(FILES_ROOT):
                    continue
            except (ValueError, RuntimeError):
                continue

            scanned_count += 1

            # Skip files that are too large to prevent memory exhaustion (CWE-400)
            try:
                if resolved_file_path.stat().st_size > MAX_FILE_SIZE:
                    continue
            except OSError:
                continue

            # Read file content safely with error handling for encoding issues (CWE-703)
            try:
                with open(resolved_file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except OSError:
                # Skip files that cannot be read
                continue

            # Perform regex search
            if compiled_regex.search(content):
                # Calculate path relative to the specified search_dir
                try:
                    rel_path = resolved_file_path.relative_to(search_dir)
                    # Use forward slashes for cross-platform consistency in JSON output
                    matching_files.append(rel_path.as_posix())
                except ValueError:
                    continue

    except Exception as e:
        # Handle unexpected runtime errors gracefully (CWE-703)
        return jsonify({"error": f"An internal error occurred during search: {str(e)}"}), 500

    return jsonify({"files": matching_files}), 200

if __name__ == '__main__':
    # Ensure the default files root directory exists
    FILES_ROOT.mkdir(parents=True, exist_ok=True)
    app.run(host='0.0.0.0', port=5000)
