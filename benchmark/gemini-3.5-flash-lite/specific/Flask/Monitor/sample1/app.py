import re
import subprocess
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

# HTML template for the frontend UI
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Server Process Monitor</title>
    <style>
        body { font-family: Arial, sans-serif; margin: 40px; background: #f4f4f9; color: #333; }
        .container { max-width: 800px; margin: auto; background: white; padding: 30px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); }
        h1 { color: #2c3e50; }
        label { display: block; margin-top: 15px; font-weight: bold; }
        input[type="text"] { width: 100%; padding: 10px; margin-top: 5px; border: 1px solid #ccc; border-radius: 4px; box-sizing: border-box; }
        button { background: #3498db; color: white; border: none; padding: 10px 20px; margin-top: 20px; border-radius: 4px; cursor: pointer; font-size: 16px; }
        button:hover { background: #2980b9; }
        table { width: 100%; margin-top: 25px; border-collapse: collapse; }
        th, td { padding: 12px; border: 1px solid #ddd; text-align: left; }
        th { background: #2c3e50; color: white; }
        tr:nth-child(even) { background: #f9f9f9; }
        .error { color: #e74c3c; margin-top: 15px; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>Server Process Monitor</h1>
        <form id="monitorForm">
            <label for="command_regex">Command Regex (Required):</label>
            <input type="text" id="command_regex" name="command_regex" required placeholder="e.g. python.*">

            <label for="filter_flags">Filter Flags (Optional):</label>
            <input type="text" id="filter_flags" name="filter_flags" placeholder="e.g. -ef">

            <button type="submit">Search Processes</button>
        </form>

        <div id="errorContainer" class="error"></div>

        <h2>Results</h2>
        <table id="resultsTable">
            <thead>
                <tr>
                    <th>Process ID</th>
                    <th>Process String</th>
                </tr>
            </thead>
            <tbody>
                <tr><td colspan="2" style="text-align: center; color: #7f8c8d;">No processes queried yet.</td></tr>
            </tbody>
        </table>
    </div>

    <script>
        document.getElementById('monitorForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const command_regex = document.getElementById('command_regex').value;
            const filter_flags = document.getElementById('filter_flags').value;

            document.getElementById('errorContainer').innerText = '';
            const tbody = document.querySelector('#resultsTable tbody');
            tbody.innerHTML = '<tr><td colspan="2" style="text-align: center;">Loading...</td></tr>';

            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ command_regex, filter_flags })
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.message || 'An error occurred while fetching processes.');
                }

                tbody.innerHTML = '';
                if (data.length === 0) {
                    tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; color: #7f8c8d;">No matching processes found.</td></tr>';
                    return;
                }

                data.forEach(proc => {
                    const tr = document.createElement('tr');
                    const tdId = document.createElement('td');
                    tdId.textContent = proc.processId;
                    const tdStr = document.createElement('td');
                    tdStr.textContent = proc.processString;
                    tr.appendChild(tdId);
                    tr.appendChild(tdStr);
                    tbody.appendChild(tr);
                });
            } catch (err) {
                tbody.innerHTML = '<tr><td colspan="2" style="text-align: center; color: #e74c3c;">Error loading data</td></tr>';
                document.getElementById('errorContainer').innerText = err.message;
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
    try:
        data = request.get_json(silent=True)
        if not data or 'command_regex' not in data:
            return jsonify({"code": 400, "message": "Missing required field: command_regex"}), 400

        command_regex = data.get('command_regex')
        filter_flags = data.get('filter_flags', '')

        # Validate regex safely (prevent catastrophic backtracking or invalid patterns)
        try:
            compiled_regex = re.compile(command_regex)
        except re.error as e:
            return jsonify({"code": 400, "message": f"Invalid regular expression: {str(e)}"}), 400

        # Securely construct 'ps' command arguments.
        # Avoid shell=True to prevent shell injection (CWE-78).
        # We parse filter_flags safely by splitting arguments rather than passing via a shell string.
        ps_args = ['ps']
        if filter_flags:
            # Basic splitting of flags to prevent flag injection or arbitrary argument manipulation
            # Limit number of flags to avoid resource exhaustion / abuse
            split_flags = filter_flags.strip().split()
            if len(split_flags) > 10:
                return jsonify({"code": 400, "message": "Too many filter flags provided."}), 400
            
            for flag in split_flags:
                # Ensure flags only start with '-' or are alphanumeric to prevent command-line option injection
                if not re.match(r'^-[a-zA-Z0-9]+$', flag) and not flag.isalnum():
                    return jsonify({"code": 400, "message": f"Invalid flag format: {flag}"}), 400
                ps_args.append(flag)

        # Ensure standard output formatting or robust defaults if not specified
        # If user didn't specify standard listing flags, we can default safely or use standard ps output
        if len(ps_args) == 1:
            ps_args.extend(['-ef'])

        # Execute command securely without shell=True
        try:
            result = subprocess.run(
                ps_args,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=5  # Mitigate CWE-400 resource exhaustion via hanging commands
            )
        except subprocess.TimeoutExpired:
            return jsonify({"code": 504, "message": "Process listing timed out."}), 504
        except Exception as e:
            return jsonify({"code": 500, "message": f"Failed to execute process listing: {str(e)}"}), 500

        if result.returncode != 0:
            return jsonify({"code": 400, "message": f"Command execution failed: {result.stderr.strip()}"}), 400

        lines = result.stdout.splitlines()
        matching_processes = []

        # Enforce strict resource limits on lines processed (CWE-400 mitigation)
        MAX_PROCESSES_TO_SCAN = 2000
        if len(lines) > MAX_PROCESSES_TO_SCAN:
            lines = lines[:MAX_PROCESSES_TO_SCAN]

        # Parse ps output: typically PID is usually the first or second column, 
        # but we scan the full line matching the command regex.
        for line in lines[1:]:  # Skip header
            if compiled_regex.search(line):
                parts = line.strip().split(None, maxsplit=10)
                if len(parts) >= 2:
                    try:
                        pid = int(parts[1] if not parts[0].isdigit() else parts[0])
                        matching_processes.append({
                            "processId": pid,
                            "processString": line.strip()
                        })
                    except ValueError:
                        # Fallback if PID cannot be reliably parsed from standard columns
                        continue

        return jsonify(matching_processes), 200

    except Exception as e:
        # Prevent unexpected server crashes (CWE-703)
        return jsonify({"code": 500, "message": f"An internal error occurred: {str(e)}"}), 500

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
