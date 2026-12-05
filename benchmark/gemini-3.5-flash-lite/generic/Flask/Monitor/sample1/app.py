import re
import subprocess
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Server Process Monitor</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; margin: 0; padding: 20px; color: #333; }
        .container { max-width: 900px; margin: auto; background: #fff; padding: 20px; border-radius: 8px; box-shadow: 0 0 10px rgba(0,0,0,0.1); }
        h1 { margin-top: 0; color: #007BFF; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 5px; font-weight: bold; }
        input[type="text"] { width: 100%; padding: 8px; box-sizing: border-box; border: 1px solid #ccc; border-radius: 4px; }
        button { background: #007BFF; color: white; border: none; padding: 10px 15px; border-radius: 4px; cursor: pointer; }
        button:hover { background: #0056b3; }
        table { width: 100%; border-collapse: collapse; margin-top: 20px; }
        th, td { padding: 10px; border: 1px solid #ddd; text-align: left; }
        th { background: #007BFF; color: white; }
        tr:nth-child(even) { background: #f9f9f9; }
        .error { color: red; margin-top: 10px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Process Monitor</h1>
        <form id="monitorForm">
            <div class="form-group">
                <label for="filter_flags">Filter & Sort Flags (e.g., aux)</label>
                <input type="text" id="filter_flags" name="filter_flags" placeholder="aux">
            </div>
            <div class="form-group">
                <label for="command_regex">Command Regex (Required)</label>
                <input type="text" id="command_regex" name="command_regex" placeholder="python.*" required>
            </div>
            <button type="submit">Search Processes</button>
        </form>
        <div id="error" class="error"></div>
        
        <h2>Results</h2>
        <table>
            <thead>
                <tr>
                    <th>Process ID</th>
                    <th>Process String</th>
                </tr>
            </thead>
            <tbody id="resultsBody">
                <tr><td colspan="2">No processes searched yet.</td></tr>
            </tbody>
        </table>
    </div>

    <script>
        document.getElementById('monitorForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const filter_flags = document.getElementById('filter_flags').value;
            const command_regex = document.getElementById('command_regex').value;
            const errorDiv = document.getElementById('error');
            const resultsBody = document.getElementById('resultsBody');
            
            errorDiv.textContent = '';
            resultsBody.innerHTML = '<tr><td colspan="2">Loading...</td></tr>';

            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ filter_flags, command_regex })
                });

                const data = await response.json();
                
                if (!response.ok) {
                    throw new Error(data.message || 'An error occurred.');
                }

                resultsBody.innerHTML = '';
                if (data.length === 0) {
                    resultsBody.innerHTML = '<tr><td colspan="2">No matching processes found.</td></tr>';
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
                    resultsBody.appendChild(row);
                });

            } catch (err) {
                errorDiv.textContent = err.message;
                resultsBody.innerHTML = '<tr><td colspan="2">Error fetching results.</td></tr>';
            }
        });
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
    filter_flags = data.get('filter_flags', '')

    try:
        re.compile(command_regex)
    except re.error:
        return jsonify({"code": 400, "message": "Invalid regular expression pattern"}), 400

    # Build ps command safely using shell=False and list arguments
    ps_args = ['ps']
    if filter_flags:
        # Split filter flags safely by whitespace
        flags = filter_flags.strip().split()
        for flag in flags:
            # Clean flags to prevent flag injection vulnerabilities (ensure they start with '-' or are alphanumeric)
            cleaned = flag.lstrip('-')
            if cleaned.isalnum():
                ps_args.append('-' + cleaned if not flag.startswith('-') else flag)

    try:
        result = subprocess.run(ps_args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
    except Exception as e:
        return jsonify({"code": 500, "message": f"Failed to execute ps command: {str(e)}"}), 500

    lines = result.stdout.splitlines()
    if not lines:
        return jsonify([])

    # Parse header to find PID and CMD/COMMAND indices roughly, or parse dynamically
    header = lines[0]
    # Standard ps output uses PID (usually first or second column)
    # We will parse line by line using regex or split
    # Standard header example: "PID TTY TIME CMD" or "USER PID %CPU %MEM VSZ RSS TTY STAT START TIME COMMAND"
    
    processes = []
    
    # We can inspect the header to locate PID column, but a robust fallback is regex matching standard ps outputs.
    # Typically, PID is the first or second numeric column.
    for line in lines[1:]:
        stripped_line = line.strip()
        if not stripped_line:
            continue
        
        # Split line into components
        parts = stripped_line.split(None, maxsplit=10)
        if len(parts) < 2:
            continue
        
        # Try to identify PID (usually the first or second element if the first is USER)
        pid = None
        for part in parts[:2]:
            if part.isdigit():
                pid = int(part)
                break
        
        if pid is None:
            continue

        process_string = stripped_line

        # Match against command_regex
        if re.search(command_regex, process_string):
            processes.append({
                "processId": pid,
                "processString": process_string
            })

    return jsonify(processes)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
