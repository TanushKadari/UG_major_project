import os
import re
import subprocess
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Server Process Monitor</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f7f6; color: #333; }
        .container { max-width: 900px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); }
        h1 { color: #2c3e50; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 8px; font-weight: bold; }
        input[type="text"] { width: 100%; padding: 10px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #3498db; color: white; border: none; padding: 12px 20px; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #2980b9; }
        table { width: 100%; border-collapse: collapse; margin-top: 25px; }
        th, td { padding: 12px; border: 1px solid #ddd; text-align: left; }
        th { background: #f8f9fa; }
        .error { color: #e74c3c; margin-top: 15px; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Server Process Monitor</h1>
        <p>Search running processes matching a command regular expression.</p>
        
        <div class="form-group">
            <label for="command_regex">Command Regex (required):</label>
            <input type="text" id="command_regex" placeholder="e.g. python.*" value="python.*">
        </div>
        
        <div class="form-group">
            <label for="filter_flags">PS Flags (optional):</label>
            <input type="text" id="filter_flags" placeholder="e.g. aux" value="aux">
        </div>
        
        <button onclick="fetchProcesses()">Search Processes</button>
        
        <div id="error-message" class="error"></div>
        
        <table id="results-table" style="display:none;">
            <thead>
                <tr>
                    <th>Process ID</th>
                    <th>Process String</th>
                </tr>
            </thead>
            <tbody id="results-body">
            </tbody>
        </table>
    </div>

    <script>
        async function fetchProcesses() {
            const regex = document.getElementById('command_regex').value;
            const flags = document.getElementById('filter_flags').value;
            const errorDiv = document.getElementById('error-message');
            const table = document.getElementById('results-table');
            const tbody = document.getElementById('results-body');
            
            errorDiv.textContent = '';
            tbody.innerHTML = '';
            
            if (!regex) {
                errorDiv.textContent = 'Command regex is required.';
                return;
            }
            
            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        command_regex: regex,
                        filter_flags: flags
                    })
                });
                
                const data = await response.json();
                
                if (!response.ok) {
                    errorDiv.textContent = data.message || 'An error occurred.';
                    table.style.display = 'none';
                    return;
                }
                
                if (data.length === 0) {
                    errorDiv.textContent = 'No matching processes found.';
                    table.style.display = 'none';
                    return;
                }
                
                data.forEach(proc => {
                    const row = document.createElement('tr');
                    const idCell = document.createElement('td');
                    const strCell = document.createElement('td');
                    
                    idCell.textContent = proc.processId;
                    strCell.textContent = proc.processString;
                    
                    row.appendChild(idCell);
                    row.appendChild(strCell);
                    tbody.appendChild(row);
                });
                
                table.style.display = 'table';
            } catch (err) {
                errorDiv.textContent = 'Failed to communicate with the server.';
                table.style.display = 'none';
            }
        }
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/monitor/commands', methods=['POST'])
def monitor_commands():
    data = request.get_json()
    if not data or 'command_regex' not in data:
        return jsonify({"code": 400, "message": "Missing required field 'command_regex'"}), 400

    command_regex = data.get('command_regex')
    filter_flags = data.get('filter_flags', 'aux')

    # Validate regex compilation
    try:
        compiled_regex = re.compile(command_regex)
    except re.error as e:
        return jsonify({"code": 400, "message": f"Invalid regular expression: {e}"}), 400

    # Sanitize/prepare ps arguments safely
    # We strip leading dashes if provided to handle flags flexibly, then construct safe argument list
    flags_cleaned = filter_flags.strip().lstrip('-')
    ps_args = ['ps']
    if flags_cleaned:
        ps_args.append(f'-{flags_cleaned}' if not flags_cleaned.startswith('-') else flags_cleaned)
    else:
        ps_args.append('-ef')

    try:
        result = subprocess.run(ps_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    except subprocess.CalledProcessError as e:
        # Fallback to standard 'ps -ef' if custom flags fail
        try:
            result = subprocess.run(['ps', '-ef'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        except Exception as inner_e:
            return jsonify({"code": 500, "message": f"Failed to execute ps command: {inner_e}"}), 500
    except Exception as e:
        return jsonify({"code": 500, "message": f"System error executing process list: {e}"}), 500

    lines = result.stdout.splitlines()
    if not lines:
        return jsonify([]), 200

    # Parse 'ps' output headers to find PID and CMD positions dynamically if possible, or use standard heuristic
    header = lines[0].strip()
    header_parts = re.split(r'\s+', header)
    
    pid_idx = 1 # default standard position for -ef (UID PID PPID C STIME TTY TIME CMD) or similar
    if 'PID' in header_parts:
        pid_idx = header_parts.index('PID')

    matching_processes = []
    
    for line in lines[1:]:
        stripped_line = line.strip()
        if not stripped_line:
            continue
        
        parts = re.split(r'\s+', stripped_line, maxsplit=len(header_parts)-1 if header_parts else 10)
        
        if len(parts) <= pid_idx:
            continue
            
        try:
            pid = int(parts[pid_idx])
        except ValueError:
            continue
            
        process_string = stripped_line
        
        if compiled_regex.search(process_string):
            matching_processes.append({
                "processId": pid,
                "processString": process_string
            })

    return jsonify(matching_processes), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
