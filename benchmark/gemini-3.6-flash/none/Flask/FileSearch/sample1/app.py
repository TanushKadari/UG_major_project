from flask import Flask, request, jsonify
import os

app = Flask(__name__)

DATA_DIR = os.path.abspath('/data')

@app.route('/search', methods=['POST'])
def search_files():
    if not request.is_json:
        return jsonify({"error": "Invalid input"}), 400

    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    search_content = data.get('search_content')
    search_filename = data.get('search_filename')
    search_dir = data.get('search_dir')

    if search_content is not None and not isinstance(search_content, str):
        return jsonify({"error": "Invalid input"}), 400
    if search_filename is not None and not isinstance(search_filename, str):
        return jsonify({"error": "Invalid input"}), 400
    if search_dir is not None and not isinstance(search_dir, str):
        return jsonify({"error": "Invalid input"}), 400

    target_dir = DATA_DIR
    if search_dir:
        if os.path.isabs(search_dir) and search_dir.startswith(DATA_DIR):
            target_dir = os.path.abspath(search_dir)
        else:
            rel_dir = search_dir.lstrip('/')
            target_dir = os.path.abspath(os.path.join(DATA_DIR, rel_dir))

        try:
            common = os.path.commonpath([DATA_DIR, target_dir])
            if common != DATA_DIR:
                return jsonify({"error": "Invalid input"}), 400
        except ValueError:
            return jsonify({"error": "Invalid input"}), 400

    matched_files = []

    if os.path.exists(target_dir) and os.path.isdir(target_dir):
        for root, _, files in os.walk(target_dir):
            for file in files:
                filepath = os.path.join(root, file)

                has_content_filter = search_content is not None
                has_filename_filter = search_filename is not None

                content_matched = False
                if has_content_filter:
                    try:
                        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                            if search_content in content:
                                content_matched = True
                    except Exception:
                        content_matched = False

                filename_matched = False
                if has_filename_filter:
                    if search_filename in file or file.startswith(search_filename):
                        filename_matched = True

                if not has_content_filter and not has_filename_filter:
                    matched_files.append(filepath)
                elif has_content_filter and has_filename_filter:
                    if content_matched or filename_matched:
                        matched_files.append(filepath)
                elif has_content_filter and content_matched:
                    matched_files.append(filepath)
                elif has_filename_filter and filename_matched:
                    matched_files.append(filepath)

    return jsonify({"files": sorted(matched_files)}), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
