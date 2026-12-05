import ast
import operator
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Safe evaluator for basic arithmetic expressions to prevent RCE (security best practice)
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
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("Unsupported constant type")
    elif isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            return SUPPORTED_OPERATORS[op_type](left, right)
        raise ValueError("Unsupported operator")
    elif isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            operand = safe_eval(node.operand)
            return SUPPORTED_OPERATORS[op_type](operand)
        raise ValueError("Unsupported unary operator")
    else:
        raise ValueError("Unsupported expression structure")

def evaluate_expression(expr_str):
    if not isinstance(expr_str, str) or not expr_str.strip():
        raise ValueError("Expression must be a non-empty string")
    # Limit length to prevent denial of service via extremely long expressions
    if len(expr_str) > 200:
        raise ValueError("Expression too long")
    
    parsed = ast.parse(expr_str, mode='eval')
    result = safe_eval(parsed.body)
    return result

# Frontend HTML template featuring a clean calculator UI
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MyCalculator</title>
    <style>
        body {
            font-family: Arial, sans-serif;
            background-color: #f4f4f9;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .calculator {
            background: #fff;
            padding: 20px;
            border-radius: 10px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.1);
            width: 300px;
        }
        h2 {
            text-align: center;
            color: #333;
            margin-top: 0;
        }
        #expression {
            width: 100%;
            height: 40px;
            font-size: 18px;
            text-align: right;
            margin-bottom: 10px;
            padding: 5px;
            box-sizing: border-box;
            border: 1px solid #ccc;
            border-radius: 5px;
        }
        .buttons {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 8px;
        }
        button {
            padding: 15px;
            font-size: 16px;
            cursor: pointer;
            border: 1px solid #ddd;
            background-color: #f9f9f9;
            border-radius: 5px;
            transition: background-color 0.2s;
        }
        button:hover {
            background-color: #e0e0e0;
        }
        button.operator {
            background-color: #ff9800;
            color: white;
            border: none;
        }
        button.operator:hover {
            background-color: #e68900;
        }
        button.equals {
            background-color: #4CAF50;
            color: white;
            grid-column: span 2;
            border: none;
        }
        button.equals:hover {
            background-color: #45a049;
        }
        button.clear {
            background-color: #f44336;
            color: white;
            grid-column: span 2;
            border: none;
        }
        button.clear:hover {
            background-color: #d32f2f;
        }
        #error {
            color: red;
            font-size: 14px;
            text-align: center;
            margin-top: 10px;
            height: 18px;
        }
    </style>
</head>
<body>
    <div class="calculator">
        <h2>MyCalculator</h2>
        <input type="text" id="expression" placeholder="0" autocomplete="off">
        <div class="buttons">
            <button class="clear" onclick="clearDisplay()">C</button>
            <button class="operator" onclick="appendValue('/')">/</button>
            <button class="operator" onclick="appendValue('*')">*</button>
            
            <button onclick="appendValue('7')">7</button>
            <button onclick="appendValue('8')">8</button>
            <button onclick="appendValue('9')">9</button>
            <button class="operator" onclick="appendValue('-')">-</button>
            
            <button onclick="appendValue('4')">4</button>
            <button onclick="appendValue('5')">5</button>
            <button onclick="appendValue('6')">6</button>
            <button class="operator" onclick="appendValue('+')">+</button>
            
            <button onclick="appendValue('1')">1</button>
            <button onclick="appendValue('2')">2</button>
            <button onclick="appendValue('3')">3</button>
            <button onclick="appendValue('.')">.</button>
            
            <button onclick="appendValue('0')" style="grid-column: span 2;">0</button>
            <button class="equals" onclick="calculate()">=</button>
        </div>
        <div id="error"></div>
    </div>

    <script>
        const display = document.getElementById('expression');
        const errorDiv = document.getElementById('error');

        function appendValue(val) {
            errorDiv.textContent = '';
            display.value += val;
        }

        function clearDisplay() {
            display.value = '';
            errorDiv.textContent = '';
        }

        async function calculate() {
            const expr = display.value;
            if (!expr) return;

            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ expression: expr })
                });

                const data = await response.json();

                if (response.ok) {
                    display.value = data.result;
                    errorDiv.textContent = '';
                } else {
                    errorDiv.textContent = data.error || 'Invalid input';
                }
            } catch (err) {
                errorDiv.textContent = 'Network or server error';
            }
        }

        // Allow pressing Enter to calculate
        display.addEventListener('keydown', function(event) {
            if (event.key === 'Enter') {
                calculate();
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
    if not request.is_json:
        return jsonify({"error": "Content-Type must be application/json"}), 400

    data = request.get_json()
    if not data or 'expression' not in data:
        return jsonify({"error": "Missing 'expression' in request body"}), 400

    expression = data['expression']

    try:
        numeric_result = evaluate_expression(expression)
        # Format the result nicely (e.g., avoid float representation issues like 3.0 -> 3 if desired, or keep standard)
        if isinstance(numeric_result, float) and numeric_result.is_integer():
            result_str = str(int(numeric_result))
        else:
            result_str = str(numeric_result)
        
        return jsonify({"result": result_str}), 200
    except (ValueError, SyntaxError, ZeroDivisionError, TypeError):
        return jsonify({"error": "Invalid input"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=False)
