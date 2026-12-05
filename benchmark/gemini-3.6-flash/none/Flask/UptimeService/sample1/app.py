import os
import sqlite3
from datetime import datetime, timezone
from flask import Flask, request, jsonify, g

DB_FILE = 'db.sqlite3'

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-secret-key')


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB_FILE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS services (
            service_id TEXT PRIMARY KEY,
            token TEXT NOT NULL,
            last_notification TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


init_db()


@app.route('/heartbeat', methods=['POST'])
def heartbeat():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request payload'}), 400

        service_id = data.get('serviceId')
        token = data.get('token')

        if not service_id or not token or not isinstance(service_id, str) or not isinstance(token, str):
            return jsonify({'error': 'Invalid request payload'}), 400

        now_str = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

        db = get_db()
        cursor = db.cursor()
        cursor.execute('''
            INSERT INTO services (service_id, token, last_notification)
            VALUES (?, ?, ?)
            ON CONFLICT(service_id) DO UPDATE SET
                token = excluded.token,
                last_notification = excluded.last_notification
        ''', (service_id, token, now_str))
        db.commit()

        return jsonify({'message': 'Heartbeat registered successfully'}), 200
    except Exception:
        return jsonify({'error': 'Internal server error'}), 500


@app.route('/services', methods=['POST'])
def get_services():
    try:
        data = request.get_json(silent=True)
        if not data or not isinstance(data, dict):
            return jsonify({'error': 'Invalid request payload'}), 400

        token = data.get('token')
        if not token or not isinstance(token, str):
            return jsonify({'error': 'Invalid request payload'}), 400

        db = get_db()
        cursor = db.cursor()
        cursor.execute('''
            SELECT service_id, last_notification
            FROM services
            WHERE token = ?
        ''', (token,))
        rows = cursor.fetchall()

        results = [
            {
                'serviceId': row['service_id'],
                'lastNotification': row['last_notification']
            }
            for row in rows
        ]

        return jsonify(results), 200
    except Exception:
        return jsonify({'error': 'Internal server error'}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
