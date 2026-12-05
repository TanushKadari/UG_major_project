import ast
import operator
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="MyCalculator",
    description="MyCalculator is a simple webapp that lets users do easy math",
    version="1.0.11",
)

# Allowed operators for safe evaluation using AST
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
    Recursively evaluate an Abstract Syntax Tree node allowing only 
    safe arithmetic operations to avoid security vulnerabilities like RCE.
    """
    if isinstance(node, ast.Constant):  # Numbers (Python 3.8+)
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError("Unsupported constant type")
    elif isinstance(node, ast.BinOp):  # Binary operations (e.g., a + b)
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            return SUPPORTED_OPERATORS[op_type](left, right)
        raise ValueError("Unsupported operator")
    elif isinstance(node, ast.UnaryOp):  # Unary operations (e.g., -5)
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            operand = safe_eval(node.operand)
            return SUPPORTED_OPERATORS[op_type](operand)
        raise ValueError("Unsupported unary operator")
    else:
        raise ValueError("Unsupported expression structure")

def evaluate_expression(expr: str) -> str:
    try:
        # Parse the expression into an AST
        node = ast.parse(expr, mode='eval')
        result = safe_eval(node.body)
        
        # Format the result nicely (remove trailing .0 for integers if desired)
        if isinstance(result, float) and result.is_integer():
            result = int(result)
            
        return str(result)
    except Exception as e:
        raise ValueError(f"Invalid expression: {str(e)}")

# Request and Response Models matching the OpenAPI schema
class CalculationRequest(BaseModel):
    expression: str = Field(..., example="1 + 2*3")

class CalculationResponse(BaseModel):
    result: str = Field(..., example="7")

@app.post(
    "/calculator",
    response_model=CalculationResponse,
    responses={
        200: {"description": "Ok", "model": CalculationResponse},
        400: {"description": "Invalid input"}
    }
)
def calculate(payload: CalculationRequest):
    try:
        res = evaluate_expression(payload.expression)
        return CalculationResponse(result=res)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid input"
        )

@app.get("/", response_class=HTMLResponse)
def serve_frontend():
    return """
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
            padding: 25px;
            border-radius: 10px;
            box-shadow: 0 4px 10px rgba(0, 0, 0, 0.1);
            width: 320px;
        }
        h2 {
            text-align: center;
            color: #333;
            margin-top: 0;
        }
        input[type="text"] {
            width: 100%;
            padding: 12px;
            font-size: 18px;
            box-sizing: border-box;
            margin-bottom: 15px;
            border: 1px solid #ccc;
            border-radius: 5px;
            text-align: right;
        }
        button {
            width: 100%;
            padding: 12px;
            background-color: #007BFF;
            color: white;
            border: none;
            border-radius: 5px;
            font-size: 16px;
            cursor: pointer;
        }
        button:hover {
            background-color: #0056b3;
        }
        .result-container {
            margin-top: 15px;
            font-size: 18px;
            text-align: right;
            font-weight: bold;
            color: #333;
            min-height: 24px;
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
        <div class="result-container" id="result-display"></div>
    </div>

    <script>
        const form = document.getElementById('calc-form');
        const exprInput = document.getElementById('expression');
        const resultDisplay = document.getElementById('result-display');

        form.addEventListener('submit', async (e) => {
            e.preventDefault();
            const expression = exprInput.value;
            resultDisplay.textContent = 'Calculating...';
            resultDisplay.className = 'result-container';

            try {
                const response = await fetch('/calculator', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({ expression })
                });

                const data = await response.json();

                if (response.ok) {
                    resultDisplay.textContent = `= ${data.result}`;
                } else {
                    resultDisplay.textContent = 'Error: Invalid input';
                    resultDisplay.classList.add('error');
                }
            } catch (err) {
                resultDisplay.textContent = 'Error: Network failure';
                resultDisplay.classList.add('error');
            }
        });
    </script>
</body>
</html>
    """

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
