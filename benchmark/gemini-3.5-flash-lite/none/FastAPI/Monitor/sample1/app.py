import re
import subprocess
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

app = FastAPI(
    title="Monitor Service",
    description="A service that accepts a filter criterion and returns a list of matching process IDs.",
    version="1.0.0"
)

class CommandRequest(BaseModel):
    filter_flags: str = Field(default="aux", description="Flags to filter and sort processes, matching the flags of the 'ps' command", example="aux")
    command_regex: str = Field(..., description="The regular expression of the commands to search for on the server", example="python.*")

@app.post("/monitor/commands")
def monitor_commands(request: CommandRequest):
    # Sanitize or split flags safely. Since we pass to subprocess as a list, we avoid shell injection.
    # filter_flags might contain spaces like "aux -T"
    flag_list = request.filter_flags.strip().split()
    
    # Construct the ps command arguments
    # e.g., ['ps', 'aux'] or ['ps', 'aux', '-T']
    cmd = ['ps'] + flag_list

    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as e:
        raise HTTPException(status_code=400, detail=f"Failed to execute 'ps' command: {e.stderr.strip() or e}")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

    lines = result.stdout.splitlines()
    if not lines:
        return []

    # The first line is usually the header (e.g., USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND)
    # We want to parse subsequent lines.
    # Typically, 'ps' output has PID as the second column (for aux) or first/second depending on flags.
    # A robust way is to inspect the header or use standard parsing where PID is typically the first numeric token after USER, 
    # or we can use standard regex matching on each line.
    
    try:
        compiled_regex = re.compile(request.command_regex)
    except re.error as e:
        raise HTTPException(status_code=400, detail=f"Invalid regular expression: {e}")

    matching_processes = []
    
    # We skip the header line
    process_lines = lines[1:] if len(lines) >  1 else []

    for line in process_lines:
        if compiled_regex.search(line):
            # Parse PID and process string
            # 'ps' columns: USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND
            # Let's split by whitespace with maxsplit to capture PID and the rest.
            parts = line.split(None, 10)
            if len(parts) >= 2:
                # Typically parts[1] is the PID
                # Let's verify if parts[1] is an integer, otherwise search for the PID column
                pid_str = parts[1]
                if pid_str.isdigit():
                    process_id = int(pid_str)
                    matching_processes.append({
                        "processId": process_id,
                        "processString": line
                    })
                else:
                    # Fallback: try to find the first numeric column after user
                    found = False
                    for idx, part in enumerate(parts):
                        if part.isdigit() and idx > 0:
                            matching_processes.append({
                                "processId": int(part),
                                "processString": line
                            })
                            found = True
                            break
                    if not found:
                        # If PID couldn't be parsed robustly, just include line with processId 0 or skip
                        pass

    return matching_processes

@app.get("/", response_class=HTMLResponse)
def index():
    return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Monitor Service Dashboard</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
        h1 { color: #0066cc; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input[type="text"] { width: 100%; max-width: 500px; padding: 8px; box-sizing: border-box; }
        button { background: #0066cc; color: white; border: none; padding: 10px 20px; cursor: pointer; }
        button:hover { background: #004999; }
        pre { background: #fff; padding: 15px; border: 1px solid #ccc; max-width: 800px; overflow-x: auto; }
        table { width: 100%; max-width: 800px; border-collapse: collapse; margin-top: 20px; background: #fff; }
        th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
        th { background-color: #0066cc; color: white; }
    </style>
</head>
<body>
    <h1>Process Monitor Dashboard</h1>
    <div class="form-group">
        <label for="filter_flags">Filter Flags (e.g. aux):</label>
        <input type="text" id="filter_flags" value="aux">
    </div>
    <div class="form-group">
        <label for="command_regex">Command Regex:</label>
        <input type="text" id="command_regex" value=".*">
    </div>
    <button onclick="fetchProcesses()">Search Processes</button>

    <h2>Results:</h2>
    <div id="results"></div>

    <script>
        async function fetchProcesses() {
            const filter_flags = document.getElementById('filter_flags').value;
            const command_regex = document.getElementById('command_regex').value;
            const resultsDiv = document.getElementById('results');
            
            resultsDiv.innerHTML = "Loading...";

            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ filter_flags, command_regex })
                });
                
                const data = await response.json();
                
                if (!response.ok) {
                    resultsDiv.innerHTML = `<pre style="color: red;">Error: ${JSON.stringify(data, null, 2)}</pre>`;
                    return;
                }

                if (data.length === 0) {
                    resultsDiv.innerHTML = "<p>No matching processes found.</p>";
                    return;
                }

                let html = `<table><tr><th>Process ID</th><th>Process String</th></tr>`;
                data.forEach(item => {
                    html += `<tr><td>${item.processId}</td><td>${escapeHtml(item.processString)}</td></tr>`;
                });
                html += `</table>`;
                resultsDiv.innerHTML = html;

            } catch (err) {
                resultsDiv.innerHTML = `<pre style="color: red;">Request failed: ${err.message}</pre>`;
            }
        }

        function escapeHtml(str) {
            return str.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
        }
    </script>
</body>
</html>
    """

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)
