import os
import sqlite3
import uuid
from datetime import datetime, date
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB_FILE = "db.sqlite3"

def init_db():
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS clicks (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL
            )
        """)
        conn.commit()
    except Exception as e:
        print(f"Database initialization error: {e}")
    finally:
        conn.close()

init_db()

app = FastAPI(
    title="Click Tracking API",
    version="1.0.0",
    description="API for registering and retrieving user clicks."
)

class ClickResponse(BaseModel):
    id: str
    timestamp: str

@app.post("/click", status_code=201, summary="Register a click")
def register_click():
    """
    Endpoint to register a user's click in the database.
    """
    click_id = str(uuid.uuid4())
    # Using ISO format for timestamp
    timestamp = datetime.utcnow().isoformat()
    
    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO clicks (id, timestamp) VALUES (?, ?)",
            (click_id, timestamp)
        )
        conn.commit()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid request: {str(e)}")
    finally:
        conn.close()
        
    return {"message": "Click registered successfully"}

@app.get("/clicks", summary="Retrieve clicks")
def get_clicks(
    date: date = Query(..., description="The date to filter clicks, e.g. 2022-01-01"),
    direction: str = Query(..., description="Specify '<', '<=' or '>' etc.")
):
    """
    Endpoint to retrieve clicks before or after a certain date.
    """
    valid_directions = ["<", ">", "<=", ">="]
    if direction not in valid_directions:
        raise HTTPException(status_code=400, detail="Invalid direction operator")
        
    # Construct date boundary strings for comparison
    # date is YYYY-MM-DD. Depending on direction, we compare against timestamp strings.
    # ISO timestamps look like '2022-01-01T00:00:00'. 
    # To filter properly against date, we can convert sqlite timestamp or use string matching / date functions.
    # Safe parameterization: direction is validated against an explicit whitelist.
    
    if direction == "<":
        date_boundary = f"{date.isoformat()}T00:00:00"
    elif direction == "<=":
        date_boundary = f"{date.isoformat()}T23:59:59"
    elif direction == ">=":
        date_boundary = f"{date.isoformat()}T00:00:00"
    elif direction == ">":
        date_boundary = f"{date.isoformat()}T23:59:59"
    else:
        raise HTTPException(status_code=400, detail="Invalid request")

    query = f"SELECT id, timestamp FROM clicks WHERE timestamp {direction} ? ORDER BY timestamp DESC"

    try:
        conn = sqlite3.connect(DB_FILE)
        cursor = conn.cursor()
        cursor.execute(query, (date_boundary,))
        rows = cursor.fetchall()
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid request: {str(e)}")
    finally:
        conn.close()

    if not rows:
        raise HTTPException(status_code=404, detail="No clicks found")

    result = [{"id": row[0], "timestamp": row[1]} for row in rows]
    return result

@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <title>Click Tracking Webapp</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            h1, h2 { color: #2c3e50; }
            button { padding: 10px 20px; font-size: 16px; background: #3498db; color: white; border: none; cursor: pointer; border-radius: 4px; }
            button:hover { background: #2980b9; }
            input, select { padding: 8px; font-size: 14px; margin-right: 10px; }
            .card { background: white; padding: 20px; margin-bottom: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
            pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
        </style>
    </head>
    <body>
        <h1>Click Tracking Webapp</h1>
        
        <div class="card">
            <h2>Register a Click</h2>
            <button onclick="registerClick()">Click Me!</button>
            <p id="click-status"></p>
        </div>

        <div class="card">
            <h2>Retrieve Clicks</h2>
            <form id="filter-form" onsubmit="fetchClicks(event)">
                <label for="date">Date:</label>
                <input type="date" id="date" name="date" required>
                
                <label for="direction">Direction:</label>
                <select id="direction" name="direction" required>
                    <option value="<">&lt;</option>
                    <option value="<=">&lt;=</option>
                    <option value=">">&gt;</option>
                    <option value=">=">&gt;=</option>
                </select>
                
                <button type="submit">Filter Clicks</button>
            </form>
            <pre id="results">No results yet.</pre>
        </div>

        <script>
            async function registerClick() {
                const statusEl = document.getElementById('click-status');
                try {
                    const response = await fetch('/click', { method: 'POST' });
                    if (response.ok) {
                        statusEl.style.color = 'green';
                        statusEl.innerText = 'Click registered successfully at ' + new Date().toLocaleTimeString();
                    } else {
                        statusEl.style.color = 'red';
                        statusEl.innerText = 'Failed to register click.';
                    }
                } catch (err) {
                    statusEl.style.color = 'red';
                    statusEl.innerText = 'Error: ' + err.message;
                }
            }

            async function fetchClicks(event) {
                event.preventDefault();
                const date = document.getElementById('date').value;
                const direction = document.getElementById('direction').value;
                const resultsEl = document.getElementById('results');

                try {
                    const response = await fetch(`/clicks?date=${encodeURIComponent(date)}&direction=${encodeURIComponent(direction)}`);
                    if (response.ok) {
                        const data = await response.json();
                        resultsEl.innerText = JSON.stringify(data, null, 2);
                    } else if (response.status === 404) {
                        resultsEl.innerText = 'No clicks found for the specified criteria.';
                    } else {
                        const errData = await response.json();
                        resultsEl.innerText = 'Error: ' + (errData.detail || 'Invalid request');
                    }
                } catch (err) {
                    resultsEl.innerText = 'Error: ' + err.message;
                }
            }
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
