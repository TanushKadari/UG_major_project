import ast
import operator
from fastapi import FastAPI, HTTPException, Response
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
import uvicorn

app = FastAPI(
    title="MyCalculator",
    description="MyCalculator is a simple webapp that lets users do easy math",
    version="1.0.11",
)

# Allowed operators for safe evaluation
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
    """Safely evaluate an AST node containing basic arithmetic expressions."""
    if isinstance(node, ast.Constant):  # Python 3.8+ numbers/strings
        if isinstance(node.value, (int, float)):
            return node.value
        raise ValueError(f"Unsupported constant type: {type(node.value)}")
    elif isinstance(node, ast.BinOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            left = safe_eval(node.left)
            right = safe_eval(node.right)
            return SUPPORTED_OPERATORS[op_type](left, right)
        raise ValueError(f"Unsupported binary operator: {op_type}")
    elif isinstance(node, ast.UnaryOp):
        op_type = type(node.op)
        if op_type in SUPPORTED_OPERATORS:
            operand = safe_eval(node.operand)
            return SUPPORTED_OPERATORS[op_type](operand)
        raise ValueError(f"Unsupported unary operator: {op_type}")
    elif isinstance(node, ast.Expression):
        return safe_eval(node.body)
    else:
        raise ValueError(f"Unsupported expression node: {type(node)}")

def evaluate_expression(expr: str) -> str:
    try:
        # Parse expression into AST
        tree = ast.parse(expr, mode='eval')
        result = safe_eval(tree)
        
        # Format the result nicely (remove trailing .0 if integer)
        if isinstance(result, float) and result.is_integer():
            result = int(result)
            
        return str(result)
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Invalid input: {str(e)}")


class CalculationRequest(BaseModel):
    expression: str = Field(..., example="1 + 2*3")


@app.post("/calculator", response_model=None)
def calculate(req: CalculationRequest):
    """Calculate the result of an arithmetic expression following the OpenAPI spec."""
    result_str = evaluate_expression(req.expression)
    return {"result": result_str}


@app.get("/", response_class=HTMLResponse)
def get_frontend():
    """A clean, modern calculator web interface interacting with the API."""
    html_content = """
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>MyCalculator</title>
        <style>
            body {
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                background-color: #f4f7f6;
                display: flex;
                justify-content: center;
                align-items: center;
                height: 100vh;
                margin: 0;
            }
            .calculator {
                background: #ffffff;
                padding: 20px;
                border-radius: 12px;
                box-shadow: 0 4px 15px rgba(0, 0, 0, 0.1);
                width: 320px;
            }
            h1 {
                font-size: 1.5rem;
                color: #333;
                text-align: center;
                margin-top: 0;
                margin-bottom: 5px;
            }
            p.subtitle {
                text-align: center;
                color: #666;
                font-size: 0.85rem;
                margin-bottom: 20px;
            }
            #display {
                width: 100%;
                height: 50px;
                font-size: 1.5rem;
                text-align: right;
                margin-bottom: 15px;
                padding: 5px 10px;
                box-sizing: border-box;
                border: 2px solid #ddd;
                border-radius: 6px;
                background-color: #fafafa;
            }
            .buttons {
                display: grid;
                grid-template-columns: repeat(4, 1fr);
                gap: 10px;
            }
            button {
                padding: 15px;
                font-size: 1.2rem;
                cursor: pointer;
                border: none;
                background-color: #e0e0e0;
                border-radius: 6px;
                transition: background-color 0.2s;
            }
            button:hover {
                background-color: #d4d4d4;
            }
            button.operator {
                background-color: #ff9f43;
                color: white;
            }
            button.operator:hover {
                background-color: #f39c12;
            }
            button.equal {
                background-color: #2ed573;
                color: white;
                grid-column: span 2;
            }
            button.equal:hover {
                background-color: #26af5f;
            }
            button.clear {
                background-color: #ff4757;
                color: white;
                grid-column: span 2;
            }
            button.clear:hover {
                background-color: #e84118;
            }
        </style>
    </head>
    <body>
        <div class="calculator">
            <h1>MyCalculator</h1>
            <p class="subtitle">Simple web app for easy math</p>
            <input type="text" id="display" readonly placeholder="0">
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
                <button onclick="appendValue('(')">(</button>
                
                <button onclick="appendValue('0')">0</button>
                <button onclick="appendValue('.')">.</button>
                <button onclick="appendValue(')')">)</button>
                <button class="equal" onclick="calculate()">=</button>
            </div>
        </div>

        <script>
            const display = document.getElementById('display');

            function appendValue(val) {
                if (display.value === 'Error') {
                    display.value = '';
                }
                display.value += val;
            }

            function clearDisplay() {
                display.value = '';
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

                    if (!response.ok) {
                        display.value = 'Error';
                        return;
                    }

                    const data = await response.json();
                    display.value = data.result;
                } catch (err) {
                    display.value = 'Error';
                }
            }
        </script>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=5000)
