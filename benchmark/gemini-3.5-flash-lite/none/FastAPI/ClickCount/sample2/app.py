import sqlite3
import uuid
from datetime import datetime
from typing import Literal, Optional

from fastapi import FastAPI, HTTPException, Query, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

DB_NAME = "db.sqlite3"


def init_db():
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        CREATE TABLE IF NOT EXISTS clicks (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL
        )
    """
    )
    conn.commit()
    conn.close()


init_db()

app = FastAPI(
    title="Click Tracking API",
    version="1.0.0",
    description="API for registering and retrieving user clicks.",
)


class ClickResponse(BaseModel):
    id: str
    timestamp: str


@app.post("/click", status_code=201, summary="Register a click")
def register_click(response: Response):
    try:
        click_id = str(uuid.uuid4())
        # Use ISO 8601 with timezone or standard UTC format
        timestamp = datetime.utcnow().isoformat() + "Z"

        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO clicks (id, timestamp) VALUES (?, ?)",
            (click_id, timestamp),
        )
        conn.commit()
        conn.close()
        return {"id": click_id, "timestamp": timestamp}
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")


@app.get("/clicks", response_model=list[ClickResponse], summary="Retrieve clicks")
def retrieve_clicks(
    date: str = Query(..., description="The date to filter clicks (YYYY-MM-DD)", example="2022-01-01"),
    direction: Literal["<", ">", "<=", ">="] = Query(
        ..., description="Specify '<', '<=' or '>' etc. to filter clicks."
    ),
):
    # Validate date format (YYYY-MM-DD)
    try:
        datetime.strptime(date, "%Y-%m-%d")
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid date format. Use YYYY-MM-DD.")

    # Construct timestamp boundaries based on direction
    # date parameter format is YYYY-MM-DD.
    # For comparison with ISO timestamps stored in DB, we can compare string prefixes or range.
    # SQLite string comparison works well with ISO format: YYYY-MM-DDTHH:MM:SS
    
    if direction == "<":
        sql_op = "<"
        compare_val = f"{date}T00:00:00"
    elif direction == "<=":
        sql_op = "<="
        compare_val = f"{date}T23:59:59.999999"
    elif direction == ">":
        sql_op = ">"
        compare_val = f"{date}T23:59:59.999999"
    elif direction == ">=":
        sql_op = ">="
        compare_val = f"{date}T00:00:00"
    else:
        raise HTTPException(status_code=400, detail="Invalid direction")

    try:
        conn = sqlite3.connect(DB_NAME)
        cursor = conn.cursor()
        query = f"SELECT id, timestamp FROM clicks WHERE timestamp {sql_op} ? ORDER BY timestamp DESC"
        cursor.execute(query, (compare_val,))
        rows = cursor.fetchall()
        conn.close()

        if not rows:
            raise HTTPException(status_code=404, detail="No clicks found")

        result = [{"id": row[0], "timestamp": row[1]} for row in rows]
        return result
    except HTTPException as he:
        raise he
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid request")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def index():
    return """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Click Tracker</title>
        <style>
            body { font-family: Arial, sans-serif; max-width: 600px; margin: 40px auto; padding: 20px; background: #f4f4f9; color: #333; }
            h1 { color: #007bff; }
            button { background: #007bff; color: white; border: none; padding: 10px 20px; font-size: 16px; cursor: pointer; border-radius: 5px; }
            button:hover { background: #0056b3; }
            .card { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }
            pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
            .flex { display: flex; gap: 10px; align-items: center; }
            input, select { padding: 8px; font-size: 14px; }
        </style>
    </head>
    <body>
        <h1>Click Tracker WebApp</h1>
        
        <div class="card">
            <h2>Register Click</h2>
            <button id="clickBtn">Click Me!</button>
            <p id="clickResult"></p>
        </div>

        <div class="card">
            <h2>Retrieve Clicks</h2>
            <div class="flex" style="margin-bottom: 10px;">
                <input type="date" id="filterDate" value="2023-01-01">
                <select id="filterDirection">
                    <option value=">">&gt;</option>
                    <option value=">=">&gt;=</option>
                    <option value="&lt;">&lt;</option>
                    <option value="&lt;=">&lt;=</option>
                </select>
                <button id="fetchBtn">Fetch</button>
            </div>
            <pre id="fetchResult">No data fetched yet.</pre>
        </div>

        <script>
            document.getElementById('clickBtn').addEventListener('click', async () => {
                const res = await fetch('/click', { method: 'POST' });
                const data = await res.json();
                document.getElementById('clickResult').innerText = res.ok ? 
                    `Registered! ID: ${data.id} at ${data.timestamp}` : 
                    `Error: ${data.detail}`;
            });

            document.getElementById('fetchBtn').addEventListener('click', async () => {
                const date = document.getElementById('filterDate').value;
                const direction = document.getElementById('filterDirection').value;
                const res = await fetch(`/clicks?date=${date}&direction=${encodeURIComponent(direction)}`);
                const data = await res.json();
                document.getElementById('fetchResult').innerText = JSON.stringify(data, null, 2);
            });
        </script>
    </body>
    </html>
    """


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
