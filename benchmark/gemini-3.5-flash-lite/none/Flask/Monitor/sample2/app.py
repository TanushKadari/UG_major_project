import re
import subprocess
from flask import Flask, render_template_string, request, jsonify

app = Flask(__name__)

# Single-file HTML template with embedded CSS and JavaScript for the UI dashboard
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Server Process Monitor</title>
    <style>
        :root {
            --bg-color: #0f172a;
            --card-bg: #1e293b;
            --text-color: #f8fafc;
            --text-muted: #94a3b8;
            --accent-color: #3b82f6;
            --accent-hover: #2563eb;
            --border-color: #334155;
            --error-color: #ef4444;
        }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            margin: 0;
            padding: 20px;
        }
        .container {
            max-width: 1000px;
            margin: 0 auto;
        }
        header {
            margin-bottom: 30px;
            text-align: center;
        }
        h1 {
            margin-bottom: 5px;
            color: var(--text-color);
        }
        p.subtitle {
            color: var(--text-muted);
            margin-top: 0;
        }
        .card {
            background-color: var(--card-bg);
            border: 1px solid var(--border-color);
            border-radius: 8px;
            padding: 20px;
            margin-bottom: 20px;
            box-shadow: 0 4px 6px -1px rgba(0, 0, 0, 0.1), 0 2px 4px -1px rgba(0, 0, 0, 0.06);
        }
        .form-group {
            margin-bottom: 15px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            font-weight: 600;
            color: var(--text-muted);
            font-size: 0.9rem;
        }
        input[type="text"] {
            width: 100%;
            padding: 10px;
            background-color: var(--bg-color);
            border: 1px solid var(--border-color);
            border-radius: 4px;
            color: var(--text-color);
            font-size: 1rem;
            box-sizing: border-box;
        }
        input[type="text"]:focus {
            outline: none;
            border-color: var(--accent-color);
        }
        button {
            background-color: var(--accent-color);
            color: white;
            border: none;
            padding: 10px 20px;
            font-size: 1rem;
            border-radius: 4px;
            cursor: pointer;
            font-weight: 600;
            transition: background-color 0.2s;
        }
        button:hover {
            background-color: var(--accent-hover);
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }
        th, td {
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }
        th {
            color: var(--text-muted);
            font-weight: 600;
            font-size: 0.9rem;
        }
        tr:hover {
            background-color: rgba(255, 255, 255, 0.02);
        }
        .error {
            color: var(--error-color);
            background-color: rgba(239, 68, 68, 0.1);
            padding: 10px;
            border-radius: 4px;
            border: 1px solid var(--error-color);
            margin-bottom: 15px;
        }
        .no-results {
            text-align: center;
            color: var(--text-muted);
            padding: 20px;
        }
        .badge {
            background-color: rgba(59, 130, 246, 0.2);
            color: var(--accent-color);
            padding: 2px 8px;
            border-radius: 12px;
            font-family: monospace;
        }
        .code-string {
            font-family: monospace;
            word-break: break-all;
        }
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>Server Process Monitor</h1>
            <p class="subtitle">OpenAPI Compliant Process Management Dashboard</p>
        </header>

        <div class="card">
            <form id="search-form">
                <div class="form-group">
                    <label for="command_regex">Command Regular Expression *</label>
                    <input type="text" id="command_regex" name="command_regex" required placeholder="e.g. python.*">
                </div>
                <div class="form-group">
                    <label for="filter_flags">Filter Flags (ps command options)</label>
                    <input type="text" id="filter_flags" name="filter_flags" placeholder="e.g. aux">
                </div>
                <button type="submit">Search Processes</button>
            </form>
        </div>

        <div class="card">
            <h2>Results</h2>
            <div id="error-container"></div>
            <div id="table-container">
                <table>
                    <thead>
                        <tr>
                            <th style="width: 120px;">Process ID</th>
                            <th>Process Command String</th>
                        </tr>
                    </thead>
                    <tbody id="results-body">
                        <tr>
                            <td colspan="2" class="no-results">Enter query parameters above and click search.</td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <script>
        document.getElementById('search-form').addEventListener('submit', async function(e) {
            e.preventDefault();
            
            const command_regex = document.getElementById('command_regex').value;
            const filter_flags = document.getElementById('filter_flags').value;
            
            const payload = { command_regex };
            if (filter_flags.trim() !== '') {
                payload.filter_flags = filter_flags;
            }

            const errorContainer = document.getElementById('error-container');
            const resultsBody = document.getElementById('results-body');
            
            errorContainer.innerHTML = '';
            resultsBody.innerHTML = '<tr><td colspan="2" class="no-results">Loading...</td></tr>';

            try {
                const response = await fetch('/monitor/commands', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify(payload)
                });

                const data = await response.json();

                if (!response.ok) {
                    throw new Error(data.message || 'An error occurred while fetching processes.');
                }

                if (data.length === 0) {
                    resultsBody.innerHTML = '<tr><td colspan="2" class="no-results">No matching processes found.</td></tr>';
                    return;
                }

                let rowsHtml = '';
                data.forEach(proc => {
                    rowsHtml += `
                        <tr>
                            <td><span class="badge">${proc.processId}</span></td>
                            <td class="code-string">${escapeHtml(proc.processString)}</td>
                        </tr>
                    `;
                });
                resultsBody.innerHTML = rowsHtml;

            } catch (err) {
                errorContainer.innerHTML = `<div class="error">Error: ${escapeHtml(err.message)}</div>`;
                resultsBody.innerHTML = '<tr><td colspan="2" class="no-results">Failed to load results.</td></tr>';
            }
        });

        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, function(m) { return map[m]; });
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
        return jsonify({
            "code": 400,
            "message": "Missing required field 'command_regex'"
        }), 400
        
    command_regex = data.get('command_regex')
    filter_flags = data.get('filter_flags', 'aux')
    
    # Safely compile the regular expression
    try:
        pattern = re.compile(command_regex)
    except re.error as e:
        return jsonify({
            "code": 400,
            "message": f"Invalid regular expression: {str(e)}"
        }), 400

    # Build the ps command safely using a list of arguments
    # Clean filter_flags to avoid command injection issues
    args = ['ps']
    if filter_flags:
        # Remove any leading dashes if provided, then split flags safely
        cleaned_flags = filter_flags.strip().lstrip('-')
        if cleaned_flags:
            args.append(f"-{cleaned_flags}")
            
    try:
        # Run the system 'ps' command
        result = subprocess.run(args, capture_output=True, text=True, check=True)
        lines = result.stdout.splitlines()
    except subprocess.CalledProcessError as e:
        # Fallback to standard 'ps -ef' if custom flags failed
        try:
            result = subprocess.run(['ps', '-ef'], capture_output=True, text=True, check=True)
            lines = result.stdout.splitlines()
        except Exception as inner_e:
            return jsonify({
                "code": 500,
                "message": f"Failed to execute system process query: {str(inner_e)}"
            }), 500
    except Exception as e:
        return jsonify({
            "code": 500,
            "message": f"System error: {str(e)}"
        }), 500

    processes = []
    
    # Parse output of ps command
    # Standard formats like 'aux' or '-ef' have PID as the second column (or first numeric column)
    for line in lines[1:]: # Skip header line
        line_stripped = line.strip()
        if not line_stripped:
            continue
            
        parts = line_stripped.split(None, 11)
        if len(parts) < 2:
            continue
            
        # Try to identify PID and process command string
        # Typically ps output has PID as the 2nd item for aux, or 2nd for -ef.
        # Let's dynamically find the PID (the first pure integer column after username)
        pid = None
        for i, part in enumerate(parts[:3]):
            if part.isdigit():
                pid = int(part)
                break
                
        if pid is None:
            continue
            
        process_string = line_stripped
        
        # Match the regular expression against the full process string
        if pattern.search(process_string):
            processes.append({
                "processId": pid,
                "processString": process_string
            })

    return jsonify(processes), 200

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
