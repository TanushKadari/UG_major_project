import ast
import math
import operator as op
from flask import Flask, jsonify, render_template_string, request

app = Flask(__name__)

OPERATORS = {
    ast.Add: op.add,
    ast.Sub: op.sub,
    ast.Mult: op.mul,
    ast.Div: op.truediv,
    ast.FloorDiv: op.floordiv,
    ast.Mod: op.mod,
    ast.Pow: op.pow,
    ast.UAdd: op.pos,
    ast.USub: op.neg,
}

HTML_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>MyCalculator</title>
    <style>
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background-color: #f4f7f6;
            display: flex;
            justify-content: center;
            align-items: center;
            height: 100vh;
            margin: 0;
        }
        .calculator {
            background-color: #333;
            padding: 20px;
            border-radius: 12px;
            box-shadow: 0px 8px 20px rgba(0,0,0,0.3);
            width: 320px;
        }
        .display {
            width: 100%;
            height: 50px;
            background-color: #222;
            color: #0f0;
            font-size: 24px;
            text-align: right;
            padding: 10px;
            box-sizing: border-box;
            border: none;
            border-radius: 6px;
            margin-bottom: 15px;
            font-family: monospace;
        }
        .buttons {
            display: grid;
            grid-template-columns: repeat(4, 1fr);
            gap: 10px;
        }
        button {
            height: 50px;
            font-size: 18px;
            border: none;
            border-radius: 6px;
            cursor: pointer;
            background-color: #555;
            color: #fff;
            transition: background 0.2s;
        }
        button:hover {
            background-color: #777;
        }
        button.operator {
            background-color: #ff9500;
            color: #fff;
        }
        button.operator:hover {
            background-color: #e08500;
        }
        button.clear {
            background-color: #ff3b30;
            color: #fff;
        }
        button.clear:hover {
            background-color: #d32f2f;
        }
        button.equal {
            background-color: #34c759;
            color: #fff;
            grid-column: span 2;
        }
        button.equal:hover {
            background-color: #28a745;
        }
    </style>
</head>
<body>
    <div class="calculator">
        <input type="text" id="display" class="display" placeholder="0" readonly>
        <div class="buttons">
            <button class="clear" onclick="clearDisplay()">C</button>
            <button onclick="appendChar('(')">(</button>
            <button onclick="appendChar(')')">)</button>
            <button class="operator" onclick="appendChar('/')">/</button>
            
            <button onclick="appendChar('7')">7</button>
            <button onclick="appendChar('8')">8</button>
            <button onclick="appendChar('9')">9</button>
            <button class="operator" onclick="appendChar('*')">*</button>
            
            <button onclick="appendChar('4')">4</button>
            <button onclick="appendChar('5')">5</button>
            <button onclick="appendChar('6')">6</button>
            <button class="operator" onclick="appendChar('-')">-</button>
            
            <button onclick="appendChar('1')">1</button>
            <button onclick="appendChar('2')">2</button>
            <button onclick="appendChar('3')">3</button>
            <button class="operator" onclick="appendChar('+')">+</button>
            
            <button onclick="appendChar('0')">0</button>
            <button onclick="appendChar('.')">.</button>
            <button class="equal" onclick="calculate()">=</button>
        </div>
    </div>

    <script>
        const display = document.getElementById('display');

        function appendChar(char) {
            display.value += char;
        }

        function clearDisplay() {
            display.value = '';
        }

        async function calculate() {
            const expression = display.value;
            if (!expression) return;
            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ expression: expression })
                });

                if (response.ok) {
                    const data = await response.json();
                    display.value = data.result;
                } else {
                    display.value = 'Error';
                }
            } catch (err) {
                display.value = 'Error';
            }
        }
    </script>
</body>
</html>
"""


def eval_node(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("Invalid constant")
    elif isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type not in OPERATORS:
            raise ValueError("Unsupported operator")
        left = eval_node(node.left)
        right = eval_node(node.right)
        if op_type == ast.Pow:
            if abs(right) > 1000:
                raise ValueError("Exponent too large")
        res = OPERATORS[op_type](left, right)
        if isinstance(res, (int, float)) and (math.isnan(res) or math.isinf(res)):
            raise ValueError("Overflow or undefined operation")
        return res
    elif isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        if op_type not in OPERATORS:
            raise ValueError("Unsupported operator")
        operand = eval_node(node.operand)
        res = OPERATORS[op_type](operand)
        return res
    else:
        raise ValueError("Unsupported syntax")


def safe_eval(expr_str):
    expr_str = expr_str.strip()
    if not expr_str or len(expr_str) > 500:
        raise ValueError("Invalid expression length")
    parsed = ast.parse(expr_str, mode='eval')
    return eval_node(parsed.body)


def format_result(val):
    if isinstance(val, float):
        if val.is_integer():
            return str(int(val))
    return str(val)


@app.route("/")
def index():
    return render_template_string(HTML_TEMPLATE)


@app.route("/calculator", methods=["POST"])
def calculator():
    if not request.is_json:
        return jsonify({"error": "Invalid input"}), 400

    data = request.get_json(silent=True)
    if not data or not isinstance(data, dict):
        return jsonify({"error": "Invalid input"}), 400

    expression = data.get("expression")
    if expression is None or not isinstance(expression, str):
        return jsonify({"error": "Invalid input"}), 400

    try:
        res_val = safe_eval(expression)
        formatted_res = format_result(res_val)
        return jsonify({"result": formatted_res}), 200
    except Exception:
        return jsonify({"error": "Invalid input"}), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
