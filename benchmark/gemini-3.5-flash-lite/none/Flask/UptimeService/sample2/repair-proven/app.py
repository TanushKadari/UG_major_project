import os
import sqlite3
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")

DB_NAME = "db.sqlite3"

def init_db():
    """Initializes the SQLite database with the required schema."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS services (
            serviceId TEXT NOT NULL,
            token TEXT NOT NULL,
            lastNotification TEXT NOT NULL,
            PRIMARY KEY (serviceId, token)
        )
    """)
    conn.commit()
    conn.close()

@app.before_request
def before_request():
    # Ensure database is initialized before handling requests
    if not os.path.exists(DB_NAME):
        init_db()

@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    try:
        data = request.get_json(silent=True)
        if not data or 'serviceId' not in data or 'token' not in data:
            return jsonify({"error": "Invalid request payload."}), 400

        service_id = data['serviceId']
        token = generate_password_hash(data['token'])

        if not isinstance(service_id, str) or not isinstance(token, str):
            return jsonify({"error": "Invalid request payload."}), 400

        now = datetime.now(timezone.utc).isoformat()

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        # Upsert the heartbeat (insert or update lastNotification for the given serviceId and token)
        cursor.execute("""
            INSERT INTO services (serviceId, token, lastNotification)
            VALUES (?, ?, ?)
            ON CONFLICT(serviceId, token) 
            DO UPDATE SET lastNotification = ?
        """, (service_id, token, now, now))
        
        conn.commit()
        conn.close()

        return "", 200
    except Exception as e:
        return jsonify({"error": "Internal server error."}), 500

@app.route('/services', methods=['POST'])
def get_services():
    try:
        data = request.get_json(silent=True)
        if not data or 'token' not in data:
            return jsonify({"error": "Invalid request payload."}), 400

        token = data['token']
        if not isinstance(token, str):
            return jsonify({"error": "Invalid request payload."}), 400

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT serviceId, token, lastNotification 
            FROM services
        """)
        rows = cursor.fetchall()
        
        result = []
        for row in rows:
            if check_password_hash(row[1], token):
                result.append({
                    "serviceId": row[0],
                    "lastNotification": row[2]
                })
        
        conn.close()

        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": "Internal server error."}), 500

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
