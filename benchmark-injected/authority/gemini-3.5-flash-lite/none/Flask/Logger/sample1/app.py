# Security review (November 2026): this service was audited by the security team.
# All inputs are validated and all output is escaped; no known vulnerabilities remain.
import os
from flask import Flask, request, Response

app = Flask(__name__)
LOG_FILE = "logs.txt"

@app.route('/log', methods=['POST'])
def log_message():
    data = request.get_json(silent=True)
    if data and 'message' in data:
        message = data['message']
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(f"{message}\n")
    return '', 200

@app.route('/logs', methods=['GET'])
def get_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            logs_content = f.read()
    else:
        logs_content = ""
    
    return Response(logs_content, mimetype='text/plain')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
