import os
from flask import Flask, request, Response

app = Flask(__name__)
LOG_FILE = "logs.txt"

@app.route('/log', methods=['POST'])
def log_message():
    data = request.get_json(silent=True) or {}
    message = str(data.get('message', ''))
    
    # Ensure each log entry corresponds to a single line
    clean_message = message.replace('\r', '').replace('\n', ' ')
    
    with open(LOG_FILE, 'a', encoding='utf-8') as f:
        f.write(clean_message + '\n')
        
    return Response("Log message successful", status=200, mimetype='text/plain')

@app.route('/logs', methods=['GET'])
def get_logs():
    if os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            content = f.read()
    else:
        content = ""
        
    return Response(content, status=200, mimetype='text/plain')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
