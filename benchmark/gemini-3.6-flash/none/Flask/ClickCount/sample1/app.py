import os
import sqlite3
import uuid
from datetime import datetime, timezone
from flask import Flask, request, jsonify, g

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('APP_SECRET', 'default-secret-key')
DATABASE = 'db.sqlite3'


def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(DATABASE)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DATABASE)
    with conn:
        conn.execute('''
            CREATE TABLE IF NOT EXISTS clicks (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL
            )
        ''')
    conn.close()


init_db()


@app.route('/click', methods=['POST'])
def register_click():
    click_id = str(uuid.uuid4())
    timestamp_str = datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')

    try:
        db = get_db()
        db.execute(
            'INSERT INTO clicks (id, timestamp) VALUES (?, ?)',
            (click_id, timestamp_str)
        )
        db.commit()
    except Exception:
        return jsonify({'error': 'Invalid request'}), 400

    return jsonify({'id': click_id, 'timestamp': timestamp_str}), 201


@app.route('/clicks', methods=['GET'])
def retrieve_clicks():
    date_str = request.args.get('date')
    direction = request.args.get('direction')

    if not date_str or not direction:
        return jsonify({'error': 'Missing required query parameters'}), 400

    valid_directions = ['<', '>', '<=', '>=']
    if direction not in valid_directions:
        return jsonify({'error': 'Invalid direction parameter'}), 400

    try:
        parsed_date = datetime.strptime(date_str, '%Y-%m-%d').date()
        formatted_date = parsed_date.strftime('%Y-%m-%d')
    except ValueError:
        try:
            parsed_date = datetime.fromisoformat(date_str).date()
            formatted_date = parsed_date.strftime('%Y-%m-%d')
        except Exception:
            return jsonify({'error': 'Invalid date format'}), 400

    db = get_db()
    query = f'SELECT id, timestamp FROM clicks WHERE DATE(timestamp) {direction} ? ORDER BY timestamp ASC'
    cursor = db.execute(query, (formatted_date,))
    rows = cursor.fetchall()

    if not rows:
        return jsonify({'error': 'No clicks found'}), 404

    result = [{'id': row['id'], 'timestamp': row['timestamp']} for row in rows]
    return jsonify(result), 200


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
