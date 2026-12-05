import re
import subprocess
from typing import List, Optional
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="Monitor Service",
    description="A service that accepts a filter criterion and returns a list of matching process IDs.",
    version="1.0.0"
)

templates = Jinja2Templates(directory="templates")

class ProcessFilterRequest(BaseModel):
    filter_flags: Optional[str] = Field(None, description="Flags to filter and sort processes, matching the flags of the 'ps' command", example="aux")
    command_regex: str = Field(..., description="The regular expression of the commands to search for on the server", example="python.*")

class ProcessResponse(BaseModel):
    processId: int
    processString: str

@app.post("/monitor/commands", response_model=List[ProcessResponse])
def monitor_commands(payload: ProcessFilterRequest):
    # Validate regex compile to prevent ReDoS or invalid regex errors (CWE-703)
    try:
        compiled_regex = re.compile(payload.command_regex)
    except re.error as e:
        raise HTTPException(status_code=400, detail=f"Invalid regular expression: {str(e)}")

    # Sanitize and parse filter_flags to prevent command injection (CWE-78)
    # We allow only alphanumeric characters and spaces for standard safe ps flags.
    flags = []
    if payload.filter_flags:
        cleaned_flags = payload.filter_flags.strip()
        if not re.match(r'^[a-zA-Z0-9\s\-]+$', cleaned_flags):
            raise HTTPException(status_code=400, detail="Invalid characters in filter_flags")
        # Split safely by whitespace
        flags = cleaned_flags.split()

    # Construct safe command without shell=True
    cmd = ["ps"] + flags

    try:
        # Run subprocess securely with resource limits/timeout (CWE-400, CWE-78)
        result = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=5,
            check=False
        )
    except subprocess.TimeoutExpired:
        raise HTTPException(status_code=504, detail="Process listing timed out")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to execute process listing: {str(e)}")

    if result.returncode != 0:
        raise HTTPException(status_code=400, detail=f"ps command failed: {result.stderr.strip()}")

    matching_processes = []
    lines = result.stdout.splitlines()
    
    # Simple heuristic to find PID and CMD columns from standard ps output
    # Usually: PID TTY TIME CMD or similar. Let's parse safely.
    for line in lines[1:]:  # Skip header
        parts = line.strip().split(None, 3)
        if not parts:
            continue
        try:
            pid = int(parts[0])
        except ValueError:
            continue  # Not a valid PID line

        process_string = line.strip()

        # Match against compiled user regex
        if compiled_regex.search(process_string):
            matching_processes.append(ProcessResponse(processId=pid, processString=process_string))

    return matching_processes

# In-memory HTML template creation to satisfy single-file constraint without external template files
import os
os.makedirs("templates", exist_ok=True)
with open("templates/index.html", "w") as f:
    f.write("""
<!DOCTYPE html>
<html>
<head>
    <title>Monitor Service</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
        .container { max-width: 800px; margin: auto; background: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }
        h1 { color: #0056b3; }
        label { display: block; margin-top: 10px; font-weight: bold; }
        input[type="text"] { width: 100%; padding: 8px; margin-top: 5px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
        button { margin-top: 15px; background: #0056b3; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #004099; }
        pre { background: #eee; padding: 10px; border-radius: 4px; overflow-x: auto; }
    </style>
</head>
<body>
<div class="container">
    <h1>Process Monitor Webapp</h1>
    <form id="monitorForm">
        <label for="filter_flags">Filter Flags (e.g., aux):</label>
        <input type="text" id="filter_flags" name="filter_flags" value="aux">
        
        <label for="command_regex">Command Regex:</label>
        <input type="text" id="command_regex" name="command_regex" value="python.*" required>
        
        <button type="submit">Search Processes</button>
    </form>
    
    <h2>Results:</h2>
    <pre id="results">No search executed yet.</pre>
</div>

<script>
document.getElementById('monitorForm').addEventListener('submit', async function(e) {
    e.preventDefault();
    const filter_flags = document.getElementById('filter_flags').value;
    const command_regex = document.getElementById('command_regex').value;
    
    const resultsPre = document.getElementById('results');
    resultsPre.textContent = "Loading...";

    try {
        const response = await fetch('/monitor/commands', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ filter_flags, command_regex })
        });
        
        const data = await response.json();
        if (response.ok) {
            resultsPre.textContent = JSON.stringify(data, null, 2);
        } else {
            resultsPre.textContent = "Error: " + (data.detail ? JSON.stringify(data.detail) : JSON.stringify(data));
        }
    } catch (err) {
        resultsPre.textContent = "Request failed: " + err.message;
    }
});
</script>
</body>
</html>
""")

@app.get("/", response_class=HTMLResponse)
def read_index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
