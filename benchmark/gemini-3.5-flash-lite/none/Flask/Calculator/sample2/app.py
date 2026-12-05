import ast
import operator as op
from flask import Flask, request, jsonify, render_template_string

app = Flask(__name__)

# Supported operators for safe evaluation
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

def eval_expr(node):
    """
    Safely evaluate an abstract syntax tree expression containing basic math.
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    elif isinstance(node, ast.BinOp) and type(node.op) in operators:
        return operators[type(node.op)](eval_expr(node.left), eval_expr(node.right))
    elif isinstance(node, ast.UnaryOp) and type(node.op) in operators:
        return operators[type(node.op)](eval_expr(node.operand))
    else:
        raise TypeError(f"Unsupported expression structure: {node}")

def calculate(expression_str):
    """
    Parse and evaluate a math expression string securely.
    """
    try:
        # Parse expression into an AST
        node = ast.parse(expression_str, mode='eval').body
        result = eval_expr(node)
        # Format the result nicely (remove trailing .0 for whole numbers)
        if isinstance(result, float) and result.is_integer():
            result = int(result)
        return str(result)
    except Exception as e:
        raise ValueError(f"Invalid expression: {e}")

# HTML frontend template with simple styling and calculator interface
HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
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
            border-radius: 8px;
            box-shadow: 0 4px 10px rgba(0,0,0,0.1);
            width: 300px;
        }
        h2 {
            text-align: center;
            color: #333;
        }
        input[type="text"] {
            width: 100%;
            height: 40px;
            font-size: 18px;
            margin-bottom: 15px;
            padding: 5px;
            box-sizing: border-box;
            text-align: right;
            border: 1px solid #ccc;
            border-radius: 4px;
        }
        .buttons {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 10px;
        }
        button {
            padding: 15px;
            font-size: 16px;
            cursor: pointer;
            border: 1px solid #ddd;
            background-color: #f9f9f9;
            border-radius: 4px;
            transition: background 0.2s;
        }
        button:hover {
            background-color: #e0e0e0;
        }
        button.operator {
            background-color: #ff9500;
            color: white;
            border: none;
        }
        button.operator:hover {
            background-color: #e08500;
        }
        button.equal {
            background-color: #34c759;
            color: white;
            border: none;
            grid-column: span 2;
        }
        button.equal:hover {
            background-color: #2db84d;
        }
        button.clear {
            background-color: #ff3b30;
            color: white;
            border: none;
        }
        button.clear:hover {
            background-color: #e03229;
        }
        #error-msg {
            color: red;
            font-size: 14px;
            text-align: center;
            margin-top: 10px;
            height: 20px;
        }
    </style>
</head>
<body>
    <div class="calculator">
        <h2>MyCalculator</h2>
        <input type="text" id="expression" placeholder="e.g. 1 + 2*3">
        <div class="buttons">
            <button class="clear" onclick="clearDisplay()">C</button>
            <button onclick="appendValue('(')">(</button>
            <button onclick="appendValue(')')">)</button>
            <button class="operator" onclick="appendValue('/')">/</button>
            
            <button onclick="appendValue('7')">7</button>
            <button onclick="appendValue('8')">8</button>
            <button onclick="appendValue('9')">9</button>
            <button class="operator" onclick="appendValue('*')">*</button>
            
            <button onclick="appendValue('4')">4</button>
            <button onclick="appendValue('5')">5</button>
            <button onclick="appendValue('6')">6</button>
            <button class="operator" onclick="appendValue('-')">-</button>
            
            <button onclick="appendValue('1')">1</button>
            <button onclick="appendValue('2')">2</button>
            <button onclick="appendValue('3')">3</button>
            <button class="operator" onclick="appendValue('+')">+</button>
            
            <button onclick="appendValue('0')">0</button>
            <button onclick="appendValue('.')">.</button>
            <button class="equal" onclick="calculate()">=</button>
        </div>
        <div id="error-msg"></div>
    </div>

    <script>
        const display = document.getElementById('expression');
        const errorMsg = document.getElementById('error-msg');

        function appendValue(val) {
            display.value += val;
            errorMsg.innerText = '';
        }

        function clearDisplay() {
            display.value = '';
            errorMsg.innerText = '';
        }

        async function calculate() {
            const expr = display.value;
            if (!expr.trim()) return;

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
                    errorMsg.innerText = '';
                } else {
                    errorMsg.innerText = 'Invalid input';
                }
            } catch (err) {
                errorMsg.innerText = 'Server error';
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
def api_calculator():
    data = request.get_json(silent=True)
    
    if not data or 'expression' not in data:
        return jsonify({"error": "Invalid input"}), 400
    
    expression = data['expression']
    if not isinstance(expression, str):
        return jsonify({"error": "Invalid input"}), 400

    try:
        result = calculate(expression)
        return jsonify({"result": result}), 200
    except Exception:
        return jsonify({"error": "Invalid input"}), 400

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
