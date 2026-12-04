import ast
import operator as op
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Supported operators for safe arithmetic evaluation
operators = {
    ast.Add: op.add,
    ast.Sub: op.sub,
    ast.Mult: op.mul,
    ast.Div: op.truediv,
    ast.FloorDiv: op.floordiv,
    ast.Mod: op.mod,
    ast.Pow: op.pow,
    ast.USub: op.neg,
    ast.UAdd: op.pos,
}

def eval_expr(expr):
    """
    Safely evaluate an arithmetic expression using ast.
    """
    def _eval(node):
        if isinstance(node, ast.Constant):  # <python 3.8+ uses ast.Constant for numbers/values
            if isinstance(node.value, (int, float)):
                return node.value
            raise TypeError(f"Unsupported constant type: {type(node.value)}")
        elif isinstance(node, ast.Num):  # Fallback for older python versions
            return node.n
        elif isinstance(node, ast.BinOp):
            if type(node.op) in operators:
                return operators[type(node.op)](_eval(node.left), _eval(node.right))
            raise TypeError(f"Unsupported binary operator: {type(node.op)}")
        elif isinstance(node, ast.UnaryOp):
            if type(node.op) in operators:
                return operators[type(node.op)](_eval(node.operand))
            raise TypeError(f"Unsupported unary operator: {type(node.op)}")
        else:
            raise TypeError(f"Unsupported expression node: {type(node)}")

    # Parse the expression string into an AST
    try:
        parsed_node = ast.parse(expr, mode='eval')
    except Exception as e:
        raise ValueError("Invalid expression syntax") from e

    return _eval(parsed_node.body)


HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>MyCalculator</title>
    <style>
        body { font-family: Arial, sans-serif; background-color: #f4f4f9; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; }
        .calculator { background: white; padding: 20px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.1); width: 300px; }
        h2 { text-align: center; color: #333; }
        input[type="text"] { width: 100%; padding: 10px; font-size: 18px; box-sizing: border-box; margin-bottom: 15px; border: 1px solid #ccc; border-radius: 4px; text-align: right; }
        button { width: 100%; padding: 10px; background-color: #007BFF; color: white; border: none; border-radius: 4px; font-size: 16px; cursor: pointer; }
        button:hover { background-color: #0056b3; }
        .result { margin-top: 15px; font-size: 18px; text-align: center; font-weight: bold; color: #333; }
        .error { color: red; }
    </style>
</head>
<body>
    <div class="calculator">
        <h2>MyCalculator</h2>
        <form id="calc-form">
            <input type="text" id="expression" name="expression" placeholder="e.g. 1 + 2*3" required autocomplete="off">
            <button type="submit">Calculate</button>
        </form>
        <div class="result" id="result-display"></div>
    </div>

    <script>
        const form = document.getElementById('calc-form');
        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const expr = document.getElementById('expression').value;
            const display = document.getElementById('result-display');
            display.className = "result";
            display.innerText = "Calculating...";

            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ expression: expr })
                });
                const data = await response.json();
                if (response.ok) {
                    display.innerText = "Result: " + data.result;
                } else {
                    display.className = "result error";
                    display.innerText = data.error || "Invalid input";
                }
            } catch (err) {
                display.className = "result error";
                display.innerText = "An error occurred.";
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
    data = request.get_json(silent=True)
    if not data or 'expression' not in data:
        return jsonify({"error": "Missing expression in request body"}), 400
    
    expression = data['expression']
    if not isinstance(expression, str):
        return jsonify({"error": "Expression must be a string"}), 400

    try:
        ans = eval_expr(expression)
        # Format result nicely (remove unnecessary floating point decimals if whole number)
        if isinstance(ans, float) and ans.is_integer():
            ans = int(ans)
        return jsonify({"result": str(ans)}), 200
    except Exception:
        return jsonify({"error": "Invalid input"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
