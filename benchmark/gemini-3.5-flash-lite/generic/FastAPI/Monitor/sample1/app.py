import re
import subprocess
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="Monitor Service",
    description="A service that accepts a filter criterion and returns a list of matching process IDs.",
    version="1.0.0"
)

class CommandRequest(BaseModel):
    filter_flags: str = Field(default="aux", description="Flags to filter and sort processes, matching the flags of the 'ps' command")
    command_regex: str = Field(..., description="The regular expression of the commands to search for on the server")

@app.post("/monitor/commands", response_model=list)
def monitor_commands(req: CommandRequest):
    # Sanitize and parse filter_flags to prevent command injection.
    # We only allow alphanumeric characters and spaces/hyphens typically used in ps flags.
    if not re.match(r'^[a-zA-Z0-9\s\-]+$', req.filter_flags):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filter_flags characters provided."
        )

    # Split flags safely
    flags_list = req.filter_flags.strip().split()
    cmd = ["ps"] + flags_list

    try:
        # Execute ps command safely without shell=True
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    except subprocess.CalledProcessError as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to execute 'ps' command: {e.stderr.strip()}"
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An unexpected error occurred: {str(e)}"
        )

    lines = result.stdout.splitlines()
    if not lines:
        return []

    # Parse header to find PID and CMD/COMMAND indices if possible, 
    # but standard 'ps aux' format usually has PID as the second column.
    # To be robust, let's parse dynamically or fall back to standard regex matching on full lines.
    
    try:
        compiled_regex = re.compile(req.command_regex)
    except re.error as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid regular expression: {str(e)}"
        )

    matching_processes = []
    header = lines[0]
    
    # Simple heuristic to find PID column position from header
    header_lower = header.lower()
    pid_idx = -1
    for i, part in enumerate(re.split(r'\s+', header_lower)):
        if part == 'pid':
            pid_idx = i
            break

    for line in lines[1:]:
        if not line.strip():
            continue
        
        # Match against the full process string
        if compiled_regex.search(line):
            parts = re.split(r'\s+', line.strip(), maxsplit=max(pid_idx, 10))
            
            process_id = None
            if pid_idx != -1 and len(parts) > pid_idx:
                try:
                    process_id = int(parts[pid_idx])
                except ValueError:
                    pass
            
            # Fallback: if PID couldn't be found via header, assume second column (common for aux)
            if process_id is None and len(parts) >= 2:
                try:
                    process_id = int(parts[1])
                except ValueError:
                    # If still not an int, try finding the first integer field
                    for p in parts:
                        if p.isdigit():
                            process_id = int(p)
                            break
            
            if process_id is not None:
                matching_processes.append({
                    "processId": process_id,
                    "processString": line
                })

    return matching_processes

@app.get("/", response_class=HTMLResponse)
def index():
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Monitor Service</title>
        <style>
            body { font-family: Arial, sans-serif; margin: 40px; background: #f4f7f6; color: #333; }
            h1 { color: #2c3e50; }
            .container { background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); max-width: 800px; }
            label { display: block; margin-top: 10px; font-weight: bold; }
            input[type="text"] { width: 100%; padding: 8px; margin-top: 5px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
            button { background: #3498db; color: white; border: none; padding: 10px 15px; margin-top: 15px; border-radius: 4px; cursor: pointer; }
            button:hover { background: #2980b9; }
            pre { background: #2c3e50; color: #ecf0f1; padding: 10px; border-radius: 4px; overflow-x: auto; }
        </style>
    </head>
    <body>
        <div class="container">
            <h1>Server Process Monitor</h1>
            <p>Query running processes using regular expressions matching the OpenAPI specification.</p>
            
            <label for="filterFlags">Filter Flags:</label>
            <input type="text" id="filterFlags" value="aux">
            
            <label for="commandRegex">Command Regex:</label>
            <input type="text" id="commandRegex" value=".*python.*">
            
            <button onclick="fetchProcesses()">Search Processes</button>
            
            <h3>Results:</h3>
            <pre id="output">{}</pre>
        </div>

        <script>
            async function fetchProcesses() {
                const filter_flags = document.getElementById('filterFlags').value;
                const command_regex = document.getElementById('commandRegex').value;
                const output = document.getElementById('output');
                
                output.innerText = "Loading...";
                
                try {
                    const response = await fetch('/monitor/commands', {
                        method: 'POST',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ filter_flags, command_regex })
                    });
                    const data = await response.json();
                    output.innerText = JSON.stringify(data, null, 2);
                } catch (err) {
                    output.innerText = "Error: " + err;
                }
            }
        </script>
    </body>
    </html>
    """

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
