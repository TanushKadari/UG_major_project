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

app = FastAPI(title="Click Tracking API", version="1.0.0", description="API for registering and retrieving user clicks.")

class ClickResponse(BaseModel):
    id: str
    timestamp: str

@app.post("/click", status_code=201)
def register_click():
    click_id = str(uuid.uuid4())
    timestamp = datetime.utcnow().isoformat()
    
    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO clicks (id, timestamp) VALUES (?, ?)", (click_id, timestamp))
        conn.commit()
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid request")
    finally:
        conn.close()
        
    return {"message": "Click registered successfully"}

@app.get("/clicks", response_model=list[ClickResponse])
def get_clicks(
    date: str = Query(..., description="The date to filter clicks, e.g., 2022-01-01", example="2022-01-01"),
    direction: str = Query(..., description="Specify '<', '<=' or '>' etc.", enum=["<", ">", "<=", ">="])
):
    # Validate date format (YYYY-MM-DD)
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD.")
    
    # Construct query based on direction
    # We want to compare against the date portion or datetime stored. 
    # SQLite timestamp is stored as ISO format string (e.g., 2023-10-27T15:30:00).
    # Comparing date strings works well with ISO format for date boundaries (e.g., timestamp < '2022-01-01' or '2022-01-01 23:59:59').
    # Let's adjust comparison based on direction.
    
    if direction == "<":
        # strictly before the start of the given date
        target_limit = f"{date} 00:00:00"
        sql_op = "<"
    elif direction == "<=":
        # before or at the end of the given date
        target_limit = f"{date} 23:59:59"
        sql_op = "<="
    elif direction == ">":
        # strictly after the end of the given date
        target_limit = f"{date} 23:59:59"
        sql_op = ">"
    elif direction == ">=":
        # on or after the start of the given date
        target_limit = f"{date} 00:00:00"
        sql_op = ">="
    else:
        raise HTTPException(status_code=400, detail="Invalid direction parameter")

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        query = f"SELECT id, timestamp FROM clicks WHERE timestamp {sql_op} ? ORDER BY timestamp DESC"
        cursor.execute(query, (target_limit,))
        rows = cursor.fetchall()
    except Exception as e:
        raise HTTPException(status_code=400, detail="Invalid request")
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
        <title>Click Tracker</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
            .card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
            button { background: #007bff; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
            button:hover { background: #0056b3; }
            input, select { padding: 8px; margin-right: 10px; border: 1px solid #ccc; border-radius: 4px; }
            pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
        </style>
    </head>
    <body>
        <h1>Click Tracking WebApp</h1>
        
        <div class="card">
            <h2>Register Click</h2>
            <button onclick="registerClick()">Click Me!</button>
            <p id="register-status"></p>
        </div>

        <div class="card">
            <h2>Retrieve Clicks</h2>
            <label for="date">Date:</label>
            <input type="date" id="date" value="2023-01-01">
            
            <label for="direction">Direction:</label>
            <select id="direction">
                <option value=">=">&gt;=</option>
                <option value=">">&gt;</option>
                <option value="<=">&lt;=</option>
                <option value="<">&lt;</option>
            </select>
            
            <button onclick="getClicks()">Search</button>
            
            <h3>Results:</h3>
            <pre id="results">No search executed yet.</pre>
        </div>

        <script>
            async function registerClick() {
                const res = await fetch('/click', { method: 'POST' });
                const status = document.getElementById('register-status');
                if (res.status === 201) {
                    status.style.color = 'green';
                    status.innerText = 'Click registered successfully at ' + new Date().toLocaleTimeString();
                } else {
                    status.style.color = 'red';
                    status.innerText = 'Failed to register click.';
                }
            }

            async function getClicks() {
                const date = document.getElementById('date').value;
                const direction = document.getElementById('direction').value;
                const resultsPre = document.getElementById('results');
                
                if (!date) {
                    alert('Please select a date');
                    return;
                }

                const res = await fetch(`/clicks?date=${encodeURIComponent(date)}&direction=${encodeURIComponent(direction)}`);
                if (res.status === 404) {
                    resultsPre.innerText = 'No clicks found for the given criteria.';
                    return;
                }
                const data = await res.json();
                resultsPre.innerText = JSON.stringify(data, null, 2);
            }
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
