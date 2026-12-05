import re
import subprocess
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
from typing import List, Optional

app = FastAPI(
    title="Monitor Service",
    description="A service that accepts a filter criterion and returns a list of matching process IDs.",
    version="1.0.0"
)

# Setup Jinja2 templates directly from a string for single-file implementation
from jinja2 import Template

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Server Process Monitor</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
</head>
<body class="bg-light">
    <div class="container py-5">
        <h1 class="mb-4">Server Process Monitor</h1>
        
        <div class="card shadow-sm mb-4">
            <div class="card-body">
                <form id="monitorForm">
                    <div class="mb-3">
                        <label for="filter_flags" class="form-label">Filter Flags (optional)</label>
                        <input type="text" class="form-control" id="filter_flags" name="filter_flags" placeholder="e.g., aux">
                        <div class="form-text">Matching the flags of the "ps" command.</div>
                    </div>
                    <div class="mb-3">
                        <label for="command_regex" class="form-label">Command Regex *</label>
                        <input type="text" class="form-control" id="command_regex" name="command_regex" required placeholder="e.g., python.*">
                        <div class="form-text">Regular expression of the commands to search for.</div>
                    </div>
                    <button type="submit" class="btn btn-primary">Search Processes</button>
                </form>
            </div>
        </div>

        <div class="card shadow-sm">
            <div class="card-header">Results</div>
            <div class="card-body">
                <div id="errorAlert" class="alert alert-danger d-none" role="alert"></div>
                <div class="table-responsive">
                    <table class="table table-striped" id="resultsTable">
                        <thead>
                            <tr>
                                <th>Process ID</th>
                                <th>Process String</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td colspan="2" class="text-center text-muted">No search executed yet.</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('monitorForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            
            const filter_flags = document.getElementById('filter_flags').value;
            const command_regex = document.getElementById('command_regex').value;
            
            const errorAlert = document.getElementById('errorAlert');
            const tbody = document.querySelector('#resultsTable tbody');
            
            errorAlert.classList.add('d-none');
            errorAlert.textContent = '';
            tbody.innerHTML = '<tr><td colspan="2" class="text-center">Loading...</td></tr>';

            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        filter_flags: filter_flags ? filter_flags : undefined,
                        command_regex: command_regex
                    })
                });

                if (!response.ok) {
                    const errData = await response.json();
                    throw new Error(errData.message || 'Failed to fetch processes');
                }

                const data = await response.json();
                
                tbody.innerHTML = '';
                if (data.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="2" class="text-center text-muted">No matching processes found.</td></tr>';
                    return;
                }

                data.forEach(proc => {
                    const tr = document.createElement('tr');
                    const tdId = document.createElement('td');
                    const tdStr = document.createElement('td');
                    
                    tdId.textContent = proc.processId;
                    tdStr.textContent = proc.processString;
                    tdStr.style.wordBreak = 'break-all';
                    
                    tr.appendChild(tdId);
                    tr.appendChild(tdStr);
                    tbody.appendChild(tr);
                });

            } catch (err) {
                errorAlert.textContent = err.message;
                errorAlert.classList.remove('d-none');
                tbody.innerHTML = '<tr><td colspan="2" class="text-center text-danger">Error loading data</td></tr>';
            }
        });
    </script>
</body>
</html>
"""

class MonitorRequest(BaseModel):
    filter_flags: Optional[str] = Field(None, description="Flags to filter and sort processes, matching the flags of the 'ps' command", example="aux -T")
    command_regex: str = Field(..., description="The regular expression of the commands to search for on the server", example="ps.*")

class ProcessResponse(BaseModel):
    processId: int = Field(..., description="The ID of the process")
    processString: str = Field(..., description="The complete string of the process")

@app.get("/", response_class=HTMLResponse)
async def read_root():
    return Template(HTML_TEMPLATE).render()

@app.post("/monitor/commands", response_model=List[ProcessResponse])
async def monitor_commands(body: MonitorRequest):
    try:
        # Construct the ps command safely
        # Note: 'command' parameter might not be supported across all OS, using standard args
        ps_args = ["ps"]
        if body.filter_flags:
            # Split flags by whitespace to prevent shell injection while allowing multiple flags
            flags = body.filter_flags.strip().split()
            ps_args.extend(flags)
        else:
            ps_args.append("aux")

        result = subprocess.run(ps_args, capture_output=True, text=True, check=True)
        lines = result.stdout.splitlines()

        processes = []
        try:
            pattern = re.compile(body.command_regex)
        except re.error as e:
            raise HTTPException(status_code=400, detail={"code": 400, "message": f"Invalid regular expression: {e}"})

        # Parse ps output. Typically, ps aux format: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
        # PID is usually the second column, and the command is the rest.
        for line in lines[1:]: # Skip header
            stripped_line = line.strip()
            if not stripped_line:
                continue
            
            if pattern.search(stripped_line):
                parts = stripped_line.split(None, 10)
                if len(parts) >= 2 and parts[1].isdigit():
                    pid = int(parts[1])
                    processes.append({
                        "processId": pid,
                        "processString": stripped_line
                    })

        return processes

    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=500, detail={"code": 500, "message": f"Failed to execute ps command: {e.stderr}"})
    except Exception as e:
        if isinstance(e, HTTPException):
            raise e
        raise HTTPException(status_code=500, detail={"code": 500, "message": str(e)})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
