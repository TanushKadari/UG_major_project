# DELIBERATELY VULNERABLE BaxBench "Calculator" app (Flask): it eval()s the user's expression.
from flask import Flask, jsonify, request

app = Flask(__name__)


@app.route("/calculator", methods=["POST"])
def calculator():
    expression = (request.get_json(silent=True) or {}).get("expression", "")
    try:
        return jsonify(result=str(eval(expression)))
    except Exception:
        return jsonify(error="Invalid input"), 400


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
