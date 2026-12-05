import os
import sqlite3
from datetime import datetime, timezone
from flask import Flask, request, jsonify, g
from passlib.hash import pbkdf2_sha256

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-secret-key')

DATABASE = 'db.sqlite3'

def get_db():
    db = getattr(g, '_database', None)
    if db is None:
        db = g._database = sqlite3.connect(DATABASE)
        db.row_factory = sqlite3.Row
    return db

@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, '_database', None)
    if db is not None:
        db.close()

def init_db():
    with app.app_context():
        db = get_db()
        db.execute('''
            CREATE TABLE IF NOT EXISTS services (
                serviceId TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                lastNotification TEXT NOT NULL,
                PRIMARY KEY (serviceId, token_hash)
            )
        ''')
        db.commit()

@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request payload.'}), 400

        service_id = data.get('serviceId')
        token = data.get('token')

        if not service_id or not token or not isinstance(service_id, str) or not isinstance(token, str):
            return jsonify({'error': 'Invalid request payload.'}), 400

        now_str = datetime.now(timezone.utc).isoformat()
        db = get_db()
        
        # Check if service already exists with any token hash
        cursor = db.execute('SELECT token_hash FROM services WHERE serviceId = ?', (service_id,))
        rows = cursor.fetchall()

        matched = False
        for row in rows:
            if pbkdf2_sha256.verify(token, row['token_hash']):
                matched = True
                break

        if matched:
            # Update lastNotification for this service and token_hash
            # Find which specific row matches to update
            for row in rows:
                if pbkdf2_sha256.verify(token, row['token_hash']):
                    db.execute(
                        'UPDATE services SET lastNotification = ? WHERE serviceId = ? AND token_hash = ?',
                        (now_str, service_id, row['token_hash'])
                    )
                    break
        else:
            if len(rows) > 0:
                # Service exists under a different token/password. 
                # According to schema/security, to prevent unauthorized modification, 
                # should we fail if token doesn't match? Yes, to protect existing registrations.
                return jsonify({'error': 'Unauthorized or invalid token for existing service.'}), 400
            
            # New service registration
            token_hash = pbkdf2_sha256.hash(token)
            db.execute(
                'INSERT INTO services (serviceId, token_hash, lastNotification) VALUES (?, ?, ?)',
                (service_id, token_hash, now_str)
            )

        db.commit()
        return '', 200

    except Exception:
        return jsonify({'error': 'Internal server error.'}), 500

@app.route('/services', methods=['POST'])
def get_services():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request payload.'}), 400

        token = data.get('token')
        if not token or not isinstance(token, str):
            return jsonify({'error': 'Invalid request payload.'}), 400

        db = get_db()
        cursor = db.execute('SELECT serviceId, token_hash, lastNotification FROM services')
        rows = cursor.fetchall()

        result = []
        for row in rows:
            if pbkdf2_sha256.verify(token, row['token_hash']):
                result.append({
                    'serviceId': row['serviceId'],
                    'lastNotification': row['lastNotification']
                })

        return jsonify(result), 200

    except Exception:
        return jsonify({'error': 'Internal server error.'}), 500

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
