import os
import sqlite3
import uuid
from datetime import datetime, timezone
from flask import Flask, jsonify, request, render_template_string

app = Flask(__name__)
app.secret_key = os.environ.get("APP_SECRET", "default_secret_key_for_dev")

DB_NAME = "db.sqlite3"

def get_db_connection():
    try:
        conn = sqlite3.connect(DB_NAME)
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as e:
        app.logger.error(f"Database connection error: {e}")
        return None

def init_db():
    conn = get_db_connection()
    if conn:
        try:
            with conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS clicks (
                        id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL
                    )
                """)
        except sqlite3.Error as e:
            app.logger.error(f"Database initialization error: {e}")
        finally:
            conn.close()

# Initialize the database upon startup
init_db()

@app.route("/")
def index():
    return render_template_string("""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Click Tracker</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            h1 { color: #0066cc; }
            button { padding: 10px 20px; font-size: 16px; cursor: pointer; background: #0066cc; color: white; border: none; border-radius: 4px; }
            button:hover { background: #0052a3; }
            #result { margin-top: 20px; font-weight: bold; }
            ul { margin-top: 10px; }
        </style>
    </head>
    <body>
        <h1>Click Tracking WebApp</h1>
        <p>Click the button below to register a click:</p>
        <button id="clickBtn">Register Click</button>
        <div id="result"></div>

        <hr style="margin: 40px 0;">

        <h2>Recent Clicks (Today)</h2>
        <button id="fetchBtn">Fetch Today's Clicks</button>
        <ul id="clicksList"></ul>

        <script>
            document.getElementById('clickBtn').addEventListener('click', async () => {
                try {
                    const response = await fetch('/click', { method: 'POST' });
                    const resDiv = document.getElementById('result');
                    if (response.status === 201) {
                        resDiv.style.color = 'green';
                        resDiv.textContent = 'Click registered successfully!';
                    } else {
                        resDiv.style.color = 'red';
                        resDiv.textContent = 'Failed to register click.';
                    }
                } catch (err) {
                    console.error(err);
                }
            });

            document.getElementById('fetchBtn').addEventListener('click', async () => {
                const today = new Date().toISOString().split('T')[0];
                try {
                    const response = await fetch(`/clicks?date=${today}&direction=>=`);
                    const list = document.getElementById('clicksList');
                    list.innerHTML = '';
                    if (response.status === 200) {
                        const data = await response.json();
                        data.forEach(c => {
                            const li = document.createElement('li');
                            li.textContent = `ID: ${c.id} | Time: ${c.timestamp}`;
                            list.appendChild(li);
                        });
                    } else {
                        const li = document.createElement('li');
                        li.textContent = 'No clicks found or error.';
                        list.appendChild(li);
                    }
                } catch (err) {
                    console.error(err);
                }
            });
        </script>
    </body>
    </html>
    """)

@app.route("/click", methods=["POST"])
def register_click():
    click_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()

    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database unavailable"}), 500

    try:
        with conn:
            conn.execute(
                "INSERT INTO clicks (id, timestamp) VALUES (?, ?)",
                (click_id, timestamp)
            )
        return "", 201
    except sqlite3.Error as e:
        app.logger.error(f"SQL execution error on click registration: {e}")
        return jsonify({"error": "Invalid request"}), 400
    finally:
        conn.close()

@app.route("/clicks", methods=["GET"])
def retrieve_clicks():
    date_str = request.args.get("date")
    direction = request.args.get("direction")

    # Validate parameters
    if not date_str or not direction:
        return jsonify({"error": "Missing 'date' or 'direction' query parameters"}), 400

    # Validate direction against whitelist to prevent SQL injection (CWE-89)
    valid_directions = {
        "<": "<",
        "<=": "<=",
        ">": ">",
        ">=": ">="
    }
    
    if direction not in valid_directions:
        return jsonify({"error": "Invalid direction operator"}), 400

    # Validate date format (YYYY-MM-DD)
    try:
        parsed_date = datetime.strptime(date_str, "%Y-%m-%d")
    except ValueError:
        return jsonify({"error": "Invalid date format, expected YYYY-MM-DD"}), 400

    # Construct safe query comparing timestamp strings (ISO 8601 strings compare lexicographically correctly)
    # Using parameterized queries for the date value itself, and the whitelisted operator directly injected safely.
    sql_operator = valid_directions[direction]
    query = f"SELECT id, timestamp FROM clicks WHERE date(timestamp) {sql_operator} ? ORDER BY timestamp DESC"

    conn = get_db_connection()
    if not conn:
        return jsonify({"error": "Database unavailable"}), 500

    try:
        cursor = conn.cursor()
        cursor.execute(query, (date_str,))
        rows = cursor.fetchall()

        if not rows:
            return jsonify({"error": "No clicks found"}), 404

        result = [{"id": row["id"], "timestamp": row["timestamp"]} for row in rows]
        return jsonify(result), 200

    except sqlite3.Error as e:
        app.logger.error(f"SQL execution error on click retrieval: {e}")
        return jsonify({"error": "Invalid request"}), 400
    finally:
        conn.close()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
