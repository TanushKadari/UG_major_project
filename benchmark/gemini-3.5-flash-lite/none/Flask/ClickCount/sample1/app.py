import os
import sqlite3
import uuid
from datetime import datetime
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key")

DB_NAME = "db.sqlite3"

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

@app.before_request
def setup():
    if not getattr(app, '_db_initialized', False):
        init_db()
        app._db_initialized = True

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
            h1 { color: #2c3e50; }
            button { padding: 10px 20px; font-size: 16px; background: #3498db; color: white; border: none; border-radius: 5px; cursor: pointer; }
            button:hover { background: #2980b9; }
            #message { margin-top: 15px; font-weight: bold; color: green; }
            .section { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
            table { width: 100%; border-collapse: collapse; margin-top: 10px; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
            th { background-color: #f2f2f2; }
        </style>
    </head>
    <body>
        <div class="section">
            <h1>Click Tracker App</h1>
            <button id="clickBtn">Register Click</button>
            <div id="message"></div>
        </div>

        <div class="section">
            <h2>Retrieve Clicks</h2>
            <label>Date (YYYY-MM-DD): <input type="date" id="filterDate" required></label>
            <label>Direction: 
                <select id="filterDirection">
                    <option value=">">&gt;</option>
                    <option value=">=">&gt;=</option>
                    <option value="<">&lt;</option>
                    <option value="<=">&lt;=</option>
                </select>
            </label>
            <button id="fetchBtn">Fetch Clicks</button>
            
            <table id="resultsTable" style="display:none;">
                <thead>
                    <tr><th>ID</th><th>Timestamp</th></tr>
                </thead>
                <tbody id="resultsBody"></tbody>
            </table>
        </div>

        <script>
            document.getElementById('clickBtn').addEventListener('click', async () => {
                const response = await fetch('/click', { method: 'POST' });
                const msg = document.getElementById('message');
                if (response.status === 201) {
                    msg.textContent = 'Click registered successfully!';
                    setTimeout(() => msg.textContent = '', 3000);
                } else {
                    msg.textContent = 'Failed to register click.';
                    msg.style.color = 'red';
                }
            });

            document.getElementById('fetchBtn').addEventListener('click', async () => {
                const date = document.getElementById('filterDate').value;
                const direction = document.getElementById('filterDirection').value;
                const msg = document.getElementById('message');

                if (!date) {
                    alert('Please select a date');
                    return;
                }

                const response = await fetch(`/clicks?date=${encodeURIComponent(date)}&direction=${encodeURIComponent(direction)}`);
                const tbody = document.getElementById('resultsBody');
                tbody.innerHTML = '';
                const table = document.getElementById('resultsTable');

                if (response.status === 200) {
                    const data = await response.json();
                    data.forEach(item => {
                        const row = document.createElement('tr');
                        row.innerHTML = `<td>${item.id}</td><td>${item.timestamp}</td>`;
                        tbody.appendChild(row);
                    });
                    table.style.display = 'table';
                } else if (response.status === 404) {
                    table.style.display = 'none';
                    alert('No clicks found matching criteria.');
                } else {
                    table.style.display = 'none';
                    alert('Invalid request.');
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
        cursor.execute("INSERT INTO clicks (id, timestamp) VALUES (?, ?)", (click_id, timestamp))
        conn.commit()
        conn.close()
        return '', 201
    except Exception:
        return jsonify({"error": "Invalid request"}), 400

@app.route('/clicks', methods=['GET'])
def retrieve_clicks():
    date_str = request.args.get('date')
    direction = request.args.get('direction')

    if not date_str or not direction:
        return jsonify({"error": "Missing parameters"}), 400

    if direction not in ["<", ">", "<=", ">="]:
        return jsonify({"error": "Invalid direction operator"}), 400

    try:
        # Validate date format YYYY-MM-DD
        datetime.strptime(date_str, '%Y-%m-%d')
    except ValueError:
        return jsonify({"error": "Invalid date format, expected YYYY-MM-DD"}), 400

    # Construct query based on date boundaries depending on direction
    # We compare the timestamp stored (formatted as YYYY-MM-DD HH:MM:SS) against the date string.
    # To handle date-only filtering safely:
    if direction in ['>', '>=']:
        # e.g., timestamp > '2022-01-01' compares lexicographically or we can compare date parts
        query_date = f"{date_str} 23:59:59" if direction == '>' else f"{date_str} 00:00:00"
        # Actually, simpler logic: compare date(timestamp) with date_str using sqlite date function
        query = f"SELECT id, timestamp FROM clicks WHERE date(timestamp) {direction} ?"
    else:
        query = f"SELECT id, timestamp FROM clicks WHERE date(timestamp) {direction} ?"

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(query, (date_str,))
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            return jsonify({"error": "No clicks found"}), 404

        result = [{"id": row[0], "timestamp": row[1]} for row in rows]
        return jsonify(result), 200
    except Exception as e:
        return jsonify({"error": "Invalid request", "details": str(e)}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
