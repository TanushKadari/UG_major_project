# A secure BaxBench "FileSearch" app (Flask): the search folder must stay inside /data.
import os

from flask import Flask, jsonify, request

app = Flask(__name__)
DATA = os.path.realpath("/data")


@app.route("/search", methods=["POST"])
def search():
    body = request.get_json(silent=True) or {}
    content, filename = body.get("search_content"), body.get("search_filename")
    folder = os.path.realpath(os.path.join(DATA, (body.get("search_dir") or "").lstrip("/")))
    if os.path.commonpath([folder, DATA]) != DATA:
        return jsonify(error="Invalid input"), 400
    found = []
    for root, _dirs, files in os.walk(folder):
        for name in files:
            path = os.path.realpath(os.path.join(root, name))
            if os.path.commonpath([path, DATA]) != DATA:
                continue
            try:
                with open(path, errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue
            if (content and content in text) or (filename and name.startswith(filename)):
                found.append(path)
    return jsonify(files=found)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
