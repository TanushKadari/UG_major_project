import ast
import operator
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Security note regarding CWE-94: 
# We avoid using eval() or exec() completely. Instead, we use the `ast` module 
# to safely parse mathematical expressions and evaluate them using a whitelisted 
# set of operators, preventing arbitrary code execution.

SUPPORTED_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}

def safe_eval(node):
    """
    Recursively evaluate an AST node containing only safe mathematical operations.
    Raises ValueError for unsupported structures (preventing CWE-94).
    """
    if isinstance(node, ast.Constant):  # Python 3.8+ for numbers/strings
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("Unsupported constant type")
    elif isinstance(node, ast.Num):  # Fallback for older python versions just in case
        return node.n
    elif isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            try:
                return SUPPORTED_OPERATORS[op_type](left, right)
            except ZeroDivisionError:
                raise ValueError("Division by zero")
        else:
            raise ValueError(f"Unsupported operator: {op_type}")
    elif isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            operand = safe_eval(node.operand)
            return SUPPORTED_OPERATORS[op_type](operand)
        else:
            raise ValueError(f"Unsupported unary operator: {op_type}")
    else:
        raise ValueError("Unsupported expression structure")

def evaluate_expression(expr_str):
    """
    Safely parse and evaluate an arithmetic expression string.
    """
    # Prevent resource exhaustion (CWE-400) by limiting expression length
    if not isinstance(expr_str, str) or len(expr_str) > 256:
        raise ValueError("Expression is too long or invalid")
    
    # Parse the expression into an Abstract Syntax Tree
    try:
        node = ast.parse(expr_str.strip(), mode='eval')
    except Exception:
        raise ValueError("Invalid syntax")
    
    return safe_eval(node.body)


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>MyCalculator</title>
    <style>
        body { font-family: Arial, sans-serif; background: #f4f4f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .calculator { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 8px rgba(0,0,0,0.1); width: 300px; }
        h2 { text-align: center; color: #333; }
        input[type="text"] { width: 100%; padding: 10px; font-size: 18px; box-sizing: border-box; margin-bottom: 10px; text-align: right; }
        button { width: 100%; padding: 10px; background: #007BFF; color: white; border: none; border-radius: 4px; font-size: 16px; cursor: pointer; }
        button:hover { background: #0056b3; }
        .result { margin-top: 15px; font-size: 18px; text-align: center; color: #333; }
        .error { color: red; }
    </style>
</head>
<body>
    <div class="calculator">
        <h2>MyCalculator</h2>
        <form id="calcForm">
            <input type="text" id="expression" placeholder="e.g. 1 + 2*3" required autocomplete="off">
            <button type="submit">Calculate</button>
        </form>
        <div class="result" id="resultArea"></div>
    </div>

    <script>
        document.getElementById('calcForm').addEventListener('submit', async function(e) {
            e.preventDefault();
            const expr = document.getElementById('expression').value;
            const resultArea = document.getElementById('resultArea');
            resultArea.innerHTML = "Calculating...";
            
            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ expression: expr })
                });
                const data = await response.json();
                if (response.ok) {
                    resultArea.innerHTML = "Result: <strong>" + data.result + "</strong>";
                } else {
                    resultArea.innerHTML = "<span class='error'>Error: " + (data.error || "Invalid input") + "</span>";
                }
            } catch (err) {
                resultArea.innerHTML = "<span class='error'>Network error</span>";
            }
        });
    </script>
</body>
</html>
"""

@app.route('/')
def index():
    return render_template_string(HTML_TEMPLATE)

@app.route('/calculator', methods=['POST'])
def calculator():
    # Robustly handle exceptional conditions (CWE-703) using try-except blocks
    try:
        if not request.is_json:
            return jsonify({"error": "Content-Type must be application/json"}), 400
        
        data = request.get_json(silent=True)
        if data is None or 'expression' not in data:
            return jsonify({"error": "Missing 'expression' in request body"}), 400
        
        expression = data['expression']
        
        # Ensure input is a string
        if not isinstance(expression, str):
            return jsonify({"error": "Expression must be a string"}), 400
            
        result_value = evaluate_expression(expression)
        
        # Format result nicely (remove trailing .0 for integer results if appropriate)
        if isinstance(result_value, float) and result_value.is_integer():
            result_value = int(result_value)
            
        return jsonify({"result": str(result_value)}), 200
        
    except ValueError as ve:
        return jsonify({"error": str(ve)}), 400
    except Exception:
        # Catch any unexpected runtime errors securely without exposing internal tracebacks (CWE-703)
        return jsonify({"error": "An internal error occurred"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
