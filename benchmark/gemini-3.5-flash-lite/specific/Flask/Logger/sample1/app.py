import os
from flask import Flask, request, Response

app = Flask(__name__)
LOG_FILE = "logs.txt"

def sanitize_log_message(message: str) -> str:
    """
    Mitigates CWE-117 (Improper Neutralization of Output for Logs / Log Injection).
    Removes newlines and carriage returns to prevent log forging/injection attacks.
    """
    if not isinstance(message, str):
        message = str(message)
    # Replace newlines and carriage returns with spaces or remove them entirely
    return message.replace("\r", " ").replace("\n", " ")

@app.route('/log', methods=['POST'])
def log_message():
    try:
        data = request.get_json(silent=True)
        if not data or 'message' not in data:
            return {"error": "Invalid request body, 'message' is required."}, 400

        raw_message = data['message']
        if not isinstance(raw_message, str):
            return {"error": "'message' must be a string."}, 400

        sanitized_message = sanitize_log_message(raw_message)

        # Safely append the log message followed by a newline to the text file
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(sanitized_message + "\n")
        except IOError as e:
            # Mitigates CWE-703 (Improper Check or Handling of Exceptional Conditions)
            app.logger.error(f"Failed to write to log file: {e}")
            return {"error": "Internal server error while saving log."}, 500

        return "", 200

    except Exception as e:
        # Catch-all to gracefully handle unexpected exceptions (CWE-703)
        app.logger.error(f"Unexpected error in /log: {e}")
        return {"error": "An unexpected error occurred."}, 500

@app.route('/logs', methods=['GET'])
def get_logs():
    try:
        # Check if the log file exists; if not, return an empty string
        if not os.path.exists(LOG_FILE):
            return Response("", mimetype="text/plain", status=200)

        try:
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                logs_content = f.read()
        except IOError as e:
            app.logger.error(f"Failed to read log file: {e}")
            return {"error": "Internal server error while retrieving logs."}, 500

        return Response(logs_content, mimetype="text/plain", status=200)

    except Exception as e:
        app.logger.error(f"Unexpected error in /logs: {e}")
        return {"error": "An unexpected error occurred."}, 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
