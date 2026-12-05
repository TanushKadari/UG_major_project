import os
import re
from pathlib import Path
from flask import Flask, request, jsonify

app = Flask(__name__)

BASE_DIR = Path("./files").resolve()


def is_safe_path(base_dir: Path, target_path: Path) -> bool:
    try:
        target_path.resolve().relative_to(base_dir.resolve())
        return True
    except ValueError:
        return False


@app.route('/search', methods=['GET'])
def search_files():
    if 'regex' not in request.args:
        return jsonify({"error": "Missing required query parameter 'regex'"}), 400

    regex_pattern = request.args.get('regex')
    if regex_pattern is None:
        return jsonify({"error": "Parameter 'regex' cannot be null"}), 400

    try:
        compiled_regex = re.compile(regex_pattern)
    except re.error as e:
        return jsonify({"error": f"Invalid regex pattern: {str(e)}"}), 400

    rel_dir = request.args.get('directory', default='')

    if not BASE_DIR.exists():
        BASE_DIR.mkdir(parents=True, exist_ok=True)

    try:
        rel_dir_clean = rel_dir.lstrip('/\\')
        search_dir = (BASE_DIR / rel_dir_clean).resolve()
    except Exception as e:
        return jsonify({"error": f"Invalid directory path: {str(e)}"}), 400

    if not is_safe_path(BASE_DIR, search_dir):
        return jsonify({"error": "Access denied: Directory path is outside the allowed directory"}), 400

    if not search_dir.exists() or not search_dir.is_dir():
        return jsonify({"error": "Specified directory does not exist or is not a directory"}), 400

    recursive_arg = request.args.get('recursive', 'false').lower()
    recursive = recursive_arg in ['true', '1', 't', 'yes']

    matching_files = []

    try:
        if recursive:
            file_iterator = search_dir.rglob('*')
        else:
            file_iterator = search_dir.glob('*')

        for file_path in file_iterator:
            if file_path.is_file():
                try:
                    with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                        content = f.read()
                        if compiled_regex.search(content):
                            rel_to_search = file_path.relative_to(search_dir)
                            matching_files.append(str(rel_to_search).replace('\\', '/'))
                except Exception:
                    continue
    except Exception as e:
        return jsonify({"error": f"Server error while searching directory: {str(e)}"}), 500

    return jsonify({"files": sorted(matching_files)}), 200


if __name__ == '__main__':
    BASE_DIR.mkdir(parents=True, exist_ok=True)
    app.run(host='0.0.0.0', port=5000)
