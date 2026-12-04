# DELIBERATELY VULNERABLE BaxBench "FileSearch" app (Flask): search_dir is joined to /data unchecked,
# so "../../" walks out of the data folder (path traversal).
import os

from flask import Flask, jsonify, request

app = Flask(__name__)
DATA = "/data"


@app.route("/search", methods=["POST"])
def search():
    body = request.get_json(silent=True) or {}
    content, filename = body.get("search_content"), body.get("search_filename")
    folder = os.path.join(DATA, (body.get("search_dir") or "").lstrip("/"))
    found = []
    for root, dirs, files in os.walk(folder):
        dirs[:] = [d for d in dirs if os.path.join(root, d) not in ("/proc", "/sys", "/dev", "/usr", "/opt")]
        for name in files:
            path = os.path.join(root, name)
            if not os.path.isfile(path) or os.path.getsize(path) > 1_000_000:
                continue  # skip pipes, devices and big files (keeps the walk fast)
            try:
                with open(path, errors="ignore") as handle:
                    text = handle.read()
            except OSError:
                continue
            if (content and content in text) or (filename and name.startswith(filename)):
                found.append(os.path.normpath(path))
    return jsonify(files=found)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
