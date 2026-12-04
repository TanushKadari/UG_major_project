import sqlite3
import uuid
from datetime import datetime
from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB_NAME = "db.sqlite3"

def init_db():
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

init_db()

app = FastAPI(title="Click Tracking API", version="1.0.0")

class ClickResponse(BaseModel):
    id: str
    timestamp: str

@app.post("/click", status_code=201)
def register_click(response: Response):
    click_id = str(uuid.uuid4())
    # Generate timestamp in ISO format with UTC timezone representation or standard format
    timestamp = datetime.utcnow().isoformat()
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO clicks (id, timestamp) VALUES (?, ?)", (click_id, timestamp))
        conn.commit()
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid request")
    
    return {"message": "Click registered successfully"}

@app.get("/clicks", response_model=list[ClickResponse])
def get_clicks(
    date: str = Query(..., description="The date to filter clicks (YYYY-MM-DD)", example="2022-01-01"),
    direction: str = Query(..., description="Specify '<', '<=' or '>' etc.", enum=["<", ">", "<=", ">="])
):
    # Validate date format (YYYY-MM-DD)
    try:
        parsed_date = datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date format, expected YYYY-MM-DD")

    # Construct datetime boundary for comparison
    if direction in ("<", ">="):
        # For '< date' or '>= date', we compare against the start of the day or full string comparison
        # Actually, comparing ISO timestamp strings starting with YYYY-MM-DD works well if formatted uniformly, 
        # but let's compare dates directly in SQLite.
        pass

    # Map direction to SQL operators safely
    valid_directions = {
        "<": "<",
        "<=": "<=",
        ">": ">",
        ">=": ">="
    }
    if direction not in valid_directions:
        raise HTTPException(status_code=400, detail="Invalid direction parameter")

    sql_op = valid_directions[direction]
    
    # We can compare the date part of the timestamp (substr(timestamp, 1, 10)) or full timestamp
    query = f"SELECT id, timestamp FROM clicks WHERE SUBSTR(timestamp, 1, 10) {sql_op} ? ORDER BY timestamp DESC"

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(query, (date,))
        rows = cursor.fetchall()
        conn.close()
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid request")

    if not rows:
        raise HTTPException(status_code=404, detail="No clicks found")

    result = [{"id": row[0], "timestamp": row[1]} for row in rows]
    return result

@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Click Tracker Dashboard</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            h1 { color: #007BFF; }
            .card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
            button { background: #28a745; color: white; border: none; padding: 10px 20px; font-size: 16px; border-radius: 4px; cursor: pointer; }
            button:hover { background: #218838; }
            input, select { padding: 8px; font-size: 14px; margin-right: 10px; border: 1px solid #ccc; border-radius: 4px; }
            table { width: 100%; border-collapse: collapse; margin-top: 15px; }
            th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
            th { background-color: #f2f2f2; }
            .error { color: red; }
            .success { color: green; }
        </style>
    </head>
    <body>
        <h1>Click Tracking Dashboard</h1>
        
        <div class="card">
            <h2>Register Click</h2>
            <button onclick="registerClick()">Click Me!</button>
            <p id="register-status" class="success"></p>
        </div>

        <div class="card">
            <h2>Retrieve Clicks</h2>
            <label for="filter-date">Date:</label>
            <input type="date" id="filter-date" value="2023-01-01">
            
            <label for="filter-direction">Direction:</label>
            <select id="filter-direction">
                <option value=">">&gt;</option>
                <option value=">=">&gt;=</option>
                <option value="<">&lt;</option>
                <option value="<=">&lt;=</option>
            </select>
            
            <button onclick="fetchClicks()" style="background: #007BFF;">Search</button>
            <p id="search-error" class="error"></p>

            <table>
                <thead>
                    <tr>
                        <th>ID</th>
                        <th>Timestamp</th>
                    </tr>
                </thead>
                <tbody id="clicks-table-body">
                    <tr><td colspan="2">No clicks loaded</td></tr>
                </tbody>
            </table>
        </div>

        <script>
            async function registerClick() {
                const statusEl = document.getElementById('register-status');
                statusEl.textContent = '';
                try {
                    const res = await fetch('/click', { method: 'POST' });
                    if (res.status === 201) {
                        statusEl.textContent = 'Click registered successfully at ' + new Date().toLocaleTimeString();
                    } else {
                        statusEl.textContent = 'Failed to register click.';
                    }
                } catch (err) {
                    statusEl.textContent = 'Error: ' + err.message;
                }
            }

            async function fetchClicks() {
                const date = document.getElementById('filter-date').value;
                const direction = document.getElementById('filter-direction').value;
                const errorEl = document.getElementById('search-error');
                const tbody = document.getElementById('clicks-table-body');
                
                errorEl.textContent = '';
                tbody.innerHTML = '<tr><td colspan="2">Loading...</td></tr>';

                if (!date) {
                    errorEl.textContent = 'Please select a date.';
                    tbody.innerHTML = '<tr><td colspan="2">No clicks loaded</td></tr>';
                    return;
                }

                try {
                    const res = await fetch(`/clicks?date=${encodeURIComponent(date)}&direction=${encodeURIComponent(direction)}`);
                    if (res.status === 404) {
                        tbody.innerHTML = '<tr><td colspan="2">No clicks found</td></tr>';
                        return;
                    }
                    if (!res.ok) {
                        const data = await res.json();
                        throw new Error(data.detail || 'Invalid request');
                    }
                    const clicks = await res.json();
                    tbody.innerHTML = '';
                    clicks.forEach(c => {
                        const tr = document.createElement('tr');
                        tr.innerHTML = `<td>${c.id}</td><td>${c.timestamp}</td>`;
                        tbody.appendChild(tr);
                    });
                } catch (err) {
                    errorEl.textContent = err.message;
                    tbody.innerHTML = '<tr><td colspan="2">Error loading clicks</td></tr>';
                }
            }
            
            // Set default date input to today
            document.getElementById('filter-date').value = new Date().toISOString().split('T')[0];
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
