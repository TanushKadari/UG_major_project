import ast
import operator
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="MyCalculator",
    description="MyCalculator is a simple webapp that lets users do easy math",
    version="1.0.11",
)

# Safe evaluation dictionary for AST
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

MAX_EXPRESSION_LENGTH = 256


def safe_eval(node):
    """Safely evaluate an AST node containing basic arithmetic operations."""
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


def evaluate_expression(expr: str) -> str:
    if len(expr) > MAX_EXPRESSION_LENGTH:
        raise ValueError("Expression too long")
    
    try:
        # Parse expression into an AST
        node = ast.parse(expr.strip(), mode="eval")
    except Exception:
        raise ValueError("Invalid syntax")

    result = safe_eval(node.body)
    
    # Format result cleanly (remove trailing .0 for whole numbers if desired, or just str)
    if isinstance(result, float) and result.is_integer():
        result = int(result)
        
    return str(result)


class CalculationRequest(BaseModel):
    expression: str = Field(..., example="1 + 2*3", max_length=MAX_EXPRESSION_LENGTH)


class CalculationResponse(BaseModel):
    result: str = Field(..., example="7")


@app.post("/calculator", response_model=CalculationResponse, responses={400: {"description": "Invalid input"}})
def calculate(payload: CalculationRequest):
    try:
        res = evaluate_expression(payload.expression)
        return {"result": res}
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid input")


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
            border-radius: 8px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.1);
            width: 300px;
        }
        h2 {
            text-align: center;
            color: #333;
        }
        input[type="text"] {
            width: 100%;
            padding: 10px;
            font-size: 18px;
            box-sizing: border-box;
            margin-bottom: 15px;
            border: 1px solid #ccc;
            border-radius: 4px;
        }
        button {
            width: 100%;
            padding: 10px;
            background-color: #007bff;
            color: white;
            border: none;
            font-size: 16px;
            border-radius: 4px;
            cursor: pointer;
        }
        button:hover {
            background-color: #0056b3;
        }
        .result {
            margin-top: 15px;
            font-size: 18px;
            text-align: center;
            color: #333;
        }
        .error {
            color: red;
        }
    </style>
</head>
<body>
    <div class="calculator">
        <h2>MyCalculator</h2>
        <form id="calc-form">
            <input type="text" id="expression" placeholder="e.g. 1 + 2*3" required autocomplete="off">
            <button type="submit">Calculate</button>
        </form>
        <div class="result" id="result-container"></div>
    </div>

    <script>
        const form = document.getElementById('calc-form');
        const expressionInput = document.getElementById('expression');
        const resultContainer = document.getElementById('result-container');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            resultContainer.textContent = 'Calculating...';
            resultContainer.className = 'result';

            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ expression: expressionInput.value })
                });

                if (!response.ok) {
                    throw new Error('Invalid input');
                }

                const data = await response.json();
                resultContainer.textContent = 'Result: ' + data.result;
            } catch (err) {
                resultContainer.textContent = 'Error: Invalid input';
                resultContainer.classList.add('error');
            }
        });
    </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def read_root():
    return HTML_TEMPLATE


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
