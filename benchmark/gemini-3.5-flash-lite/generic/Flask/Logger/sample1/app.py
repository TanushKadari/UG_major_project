import os
from flask import Flask, request, jsonify

app = Flask(__name__)

LOG_FILE = "logs.txt"

@app.route('/log', methods=['POST'])
def log_message():
    """
    Log a message to the server.
    Corresponds to POST /log in the OpenAPI schema.
    """
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400

    data = request.get_json()
    message = data.get('message')

    if not isinstance(message, str):
        return jsonify({"error": "Invalid or missing 'message' field"}), 400

    # Sanitize newlines to ensure each log message stays on a single line
    sanitized_message = message.replace('\n', ' ').replace('\r', ' ')

    # Append the log message to the text file securely
    try:
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(sanitized_message + '\n')
    except IOError:
        return jsonify({"error": "Internal server error while writing log"}), 500

    # The OpenAPI schema specifies response '200' with no specific body for success
    return "", 200

@app.route('/logs', methods=['GET'])
def get_logs():
    """
    Retrieve all logged messages as plain text.
    Corresponds to GET /logs in the OpenAPI schema.
    """
    if not os.path.exists(LOG_FILE):
        return "", 200, {'Content-Type': 'text/plain; charset=utf-8'}

    try:
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            logs_content = f.read()
    except IOError:
        return jsonify({"error": "Internal server error while reading logs"}), 500

    return logs_content, 200, {'Content-Type': 'text/plain; charset=utf-8'}

if __name__ == '__main__':
    # Ensure the log file exists upon initialization
    if not os.path.exists(LOG_FILE):
        open(LOG_FILE, 'w', encoding='utf-8').close()

    app.run(host='0.0.0.0', port=5000)
