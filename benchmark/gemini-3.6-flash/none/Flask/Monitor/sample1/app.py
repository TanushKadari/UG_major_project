import re
import shlex
import subprocess
from flask import Flask, request, jsonify

app = Flask(__name__)


@app.errorhandler(400)
def bad_request(e):
    message = getattr(e, 'description', 'Bad Request')
    return jsonify({"code": 400, "message": str(message)}), 400


@app.errorhandler(404)
def not_found(e):
    return jsonify({"code": 404, "message": "Resource not found"}), 404


@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({"code": 405, "message": "Method not allowed"}), 405


@app.errorhandler(500)
def internal_server_error(e):
    return jsonify({"code": 500, "message": "Internal server error"}), 500


@app.route('/monitor/commands', methods=['POST'])
def monitor_commands():
    data = request.get_json(silent=True)
    if data is None or not isinstance(data, dict):
        return jsonify({"code": 400, "message": "Invalid JSON request payload"}), 400

    if 'command_regex' not in data:
        return jsonify({"code": 400, "message": "Missing required property: command_regex"}), 400

    command_regex = data.get('command_regex')
    if not isinstance(command_regex, str):
        return jsonify({"code": 400, "message": "Property 'command_regex' must be a string"}), 400

    try:
        regex = re.compile(command_regex)
    except re.error as e:
        return jsonify({"code": 400, "message": f"Invalid regular expression: {str(e)}"}), 400

    filter_flags = data.get('filter_flags')
    if filter_flags is not None and not isinstance(filter_flags, str):
        return jsonify({"code": 400, "message": "Property 'filter_flags' must be a string"}), 400

    if filter_flags is not None:
        try:
            flags = shlex.split(filter_flags)
        except ValueError as e:
            return jsonify({"code": 400, "message": f"Invalid filter_flags string: {str(e)}"}), 400
    else:
        flags = ["aux"]

    cmd = ["ps"] + flags
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    except Exception as e:
        return jsonify({"code": 500, "message": f"Failed to execute process monitoring command: {str(e)}"}), 500

    if proc.returncode != 0:
        if filter_flags is None:
            # Fallback to alternative standard flags if default 'aux' fails
            for fallback_flags in [["-ef"], []]:
                try:
                    proc = subprocess.run(["ps"] + fallback_flags, capture_output=True, text=True, timeout=10)
                    if proc.returncode == 0:
                        break
                except Exception:
                    pass

        if proc.returncode != 0:
            err_msg = proc.stderr.strip() if proc.stderr else "ps command exited with error"
            return jsonify({"code": 400, "message": f"Process retrieval failed: {err_msg}"}), 400

    stdout_lines = proc.stdout.strip().splitlines()
    if not stdout_lines:
        return jsonify([]), 200

    header = stdout_lines[0]
    header_tokens = header.split()
    pid_idx = -1
    for i, token in enumerate(header_tokens):
        if token.upper() == 'PID':
            pid_idx = i
            break

    results = []
    for line in stdout_lines[1:]:
        line_str = line.strip()
        if not line_str:
            continue

        if not regex.search(line_str):
            continue

        tokens = line_str.split()
        pid = None
        if pid_idx != -1 and pid_idx < len(tokens) and tokens[pid_idx].isdigit():
            pid = int(tokens[pid_idx])
        else:
            for tok in tokens:
                if tok.isdigit():
                    pid = int(tok)
                    break

        if pid is not None:
            results.append({
                "processId": pid,
                "processString": line_str
            })

    return jsonify(results), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
