import os
import sqlite3
import uuid
from datetime import datetime, date
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default-secret-key-for-dev")

DB_NAME = "db.sqlite3"

def init_db():
    """Initialize the SQLite database and create the clicks table if it doesn't exist."""
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS clicks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

@app.before_request
def setup():
    init_db()

@app.route("/")
def index():
    """Render a simple frontend interface to test the click tracking API."""
    html_template = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Click Tracker</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            .container { max-width: 600px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
            button { padding: 10px 20px; font-size: 16px; cursor: pointer; background: #007BFF; color: white; border: none; border-radius: 4px; }
            button:hover { background: #0056b3; }
            pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
            .filter-group { margin-top: 20px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
            input, select { padding: 8px; font-size: 14px; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Click Tracking App</h1>
            <p>Click the button below to register a click:</p>
            <button id="clickBtn">Register Click</button>
            <p id="clickResponse"></p>

            <h2>Retrieve Clicks</h2>
            <div class="filter-group">
                <label>Date:</label>
                <input type="date" id="filterDate" value="{{ today }}">
                <label>Direction:</label>
                <select id="filterDirection">
                    <option value=">=">&gt;=</option>
                    <option value="<=">&lt;=</option>
                    <option value=">">&gt;</option>
                    <option value="<">&lt;</option>
                </select>
                <button id="fetchBtn">Fetch Clicks</button>
            </div>
            <pre id="results">No data fetched yet.</pre>
        </div>

        <script>
            document.getElementById('clickBtn').addEventListener('click', async () => {
                const response = await fetch('/click', { method: 'POST' });
                const respText = await response.text();
                document.getElementById('clickResponse').innerText = 'Status: ' + response.status + ' - ' + respText;
            });

            document.getElementById('fetchBtn').addEventListener('click', async () => {
                const d = document.getElementById('filterDate').value;
                const dir = document.getElementById('filterDirection').value;
                if (!d) {
                    alert('Please select a date');
                    return;
                }
                const response = await fetch(`/clicks?date=${encodeURIComponent(d)}&direction=${encodeURIComponent(dir)}`);
                const data = await response.json();
                document.getElementById('results').innerText = JSON.stringify(data, null, 2);
            });
        </script>
    </body>
    </html>
    """
    return render_template_string(html_template, today=date.today().isoformat())

@app.route("/click", methods=["POST"])
def register_click():
    """Register a click in the database as specified by OpenAPI schema."""
    try:
        click_id = str(uuid.uuid4())
        timestamp = datetime.utcnow().isoformat() + "Z"

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO clicks (id, timestamp) VALUES (?, ?)", (click_id, timestamp))
        conn.commit()
        conn.close()

        return "", 201
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route("/clicks", methods=["GET"])
def retrieve_clicks():
    """Retrieve clicks filtered by date and direction as specified by OpenAPI schema."""
    date_str = request.args.get("date")
    direction = request.args.get("direction")

    if not date_str or not direction:
        return jsonify({"error": "Missing 'date' or 'direction' query parameters"}), 400

    # Validate direction operator
    allowed_directions = {"<", ">", "<=", ">="}
    if direction not in allowed_directions:
        return jsonify({"error": "Invalid direction operator. Allowed: <, >, <=, >="}), 400

    # Validate date format (YYYY-MM-DD)
    try:
        parsed_date = datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError:
        return jsonify({"error": "Invalid date format. Expected YYYY-MM-DD"}), 400

    # Depending on direction, we can target the beginning or end of the day, 
    # but standard comparison against ISO timestamp strings works well if we compare prefixes or full timestamps.
    # A robust approach for date-only comparison: compare date portion of timestamp.
    # SQLite datetime functions: date(timestamp)
    
    query = f"SELECT id, timestamp FROM clicks WHERE date(timestamp) {direction} ?"

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(query, (date_str,))
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            return jsonify({"error": "No clicks found"}), 404

        clicks_list = [{"id": row[0], "timestamp": row[1]} for row in rows]
        return jsonify(clicks_list), 200

    except Exception as e:
        return jsonify({"error": str(e)}), 400

if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", port=5000)
