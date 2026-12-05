import os
import sqlite3
import uuid
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get('APP_SECRET', 'default-secret-key')

DB_NAME = 'db.sqlite3'

def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS clicks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL
        )
    ''')
    conn.commit()
    conn.close()

@app.route('/')
def index():
    return render_template_string('''
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Click Tracker</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            h1 { color: #444; }
            button { padding: 10px 20px; font-size: 16px; cursor: pointer; background: #007BFF; color: white; border: none; border-radius: 4px; }
            button:hover { background: #0056b3; }
            #message { margin-top: 15px; font-weight: bold; }
            .section { margin-bottom: 30px; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            ul { padding-left: 20px; }
        </style>
    </head>
    <body>
        <h1>Click Tracking WebApp</h1>
        
        <div class="section">
            <h2>Register Click</h2>
            <button id="clickBtn">Click Me!</button>
            <div id="message"></div>
        </div>

        <div class="section">
            <h2>Filter Clicks</h2>
            <label>Date (YYYY-MM-DD): <input type="date" id="filterDate"></label>
            <label>Direction: 
                <select id="filterDir">
                    <option value=">">&gt;</option>
                    <option value=">=">&gt;=</option>
                    <option value="<">&lt;</option>
                    <option value="<=">&lt;=</option>
                </select>
            </label>
            <button id="fetchBtn" style="margin-left: 10px;">Retrieve</button>
            <ul id="results"></ul>
        </div>

        <script>
            document.getElementById('clickBtn').addEventListener('click', async () => {
                const res = await fetch('/click', { method: 'POST' });
                const msg = document.getElementById('message');
                if (res.status === 201) {
                    msg.style.color = 'green';
                    msg.textContent = 'Click registered successfully!';
                } else {
                    msg.style.color = 'red';
                    msg.textContent = 'Failed to register click.';
                }
            });

            document.getElementById('fetchBtn').addEventListener('click', async () => {
                const date = document.getElementById('filterDate').value;
                const direction = document.getElementById('filterDir').value;
                const ul = document.getElementById('results');
                ul.innerHTML = '';

                if (!date) {
                    alert('Please select a date.');
                    return;
                }

                const res = await fetch(`/clicks?date=${encodeURIComponent(date)}&direction=${encodeURIComponent(direction)}`);
                if (res.status === 200) {
                    const data = await res.json();
                    data.forEach(item => {
                        const li = document.createElement('li');
                        li.textContent = `ID: ${item.id} | Timestamp: ${item.timestamp}`;
                        ul.appendChild(li);
                    });
                } else if (res.status === 404) {
                    const li = document.createElement('li');
                    li.textContent = 'No clicks found.';
                    ul.appendChild(li);
                } else {
                    alert('Invalid request parameters.');
                }
            });
        </script>
    </body>
    </html>
    ''')

@app.route('/click', methods=['POST'])
def register_click():
    click_id = str(uuid.uuid4())
    timestamp = datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute('INSERT INTO clicks (id, timestamp) VALUES (?, ?)', (click_id, timestamp))
        conn.commit()
        conn.close()
        return '', 201
    except Exception:
        return '', 400

@app.route('/clicks', methods=['GET'])
def retrieve_clicks():
    date_str = request.args.get('date')
    direction = request.args.get('direction')
    
    if not date_str or not direction:
        return jsonify({'error': 'Missing parameters'}), 400
        
    if direction not in ['<', '>', '<=', '>=']:
        return jsonify({'error': 'Invalid direction'}), 400
        
    try:
        # Validate date format YYYY-MM-DD
        datetime.strptime(date_str, '%Y-%m-%d')
    except ValueError:
        return jsonify({'error': 'Invalid date format, expected YYYY-MM-DD'}), 400
        
    # Construct date boundary query depending on direction
    # SQLite timestamp is stored as 'YYYY-MM-DD HH:MM:SS'
    # We compare against date string prefix or full datetime string bounds
    if direction == '>':
        # strictly after the end of the day or strictly greater than date string
        target = f"{date_str} 23:59:59"
    elif direction == '>=':
        target = f"{date_str} 00:00:00"
    elif direction == '<':
        target = f"{date_str} 00:00:00"
    elif direction == '<=':
        target = f"{date_str} 23:59:59"
    else:
        return jsonify({'error': 'Invalid request'}), 400

    query = f"SELECT id, timestamp FROM clicks WHERE timestamp {direction} ? ORDER BY timestamp DESC"
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(query, (target,))
        rows = cursor.fetchall()
        conn.close()
        
        if not rows:
            return '', 404
            
        result = [{'id': row[0], 'timestamp': row[1]} for row in rows]
        return jsonify(result), 200
    except Exception:
        return jsonify({'error': 'Invalid request'}), 400

if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=5000)
