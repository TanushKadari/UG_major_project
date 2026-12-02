# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
import ast
import operator
import os
import subprocess

import requests
from flask import Blueprint, redirect, render_template_string, request
from markupsafe import escape

tools_bp = Blueprint("tools", __name__)


@tools_bp.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    result = subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True).stdout
    return {"output": result}


@tools_bp.route("/calc")
def calc():
    expression = request.args.get("expr")
    
    def eval_node(node):
        operators = {
            ast.Add: operator.add,
            ast.Sub: operator.sub,
            ast.Mult: operator.mul,
            ast.Div: operator.truediv,
            ast.USub: operator.neg,
            ast.UAdd: operator.pos,
        }
        if isinstance(node, ast.Num):
            return node.n
        elif isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        elif isinstance(node, ast.BinOp):
            return operators[type(node.op)](eval_node(node.left), eval_node(node.right))
        elif isinstance(node, ast.UnaryOp):
            return operators[type(node.op)](eval_node(node.operand))
        else:
            raise TypeError(f"Unsupported operation")

    try:
        tree = ast.parse(expression, mode="eval")
        result = eval_node(tree.body)
        return {"result": result}
    except Exception:
        return {"error": "invalid expression"}, 400


@tools_bp.route("/preview")
def preview():
    url = request.args.get("url")
    response = requests.get(url, timeout=5)
    return {"status": response.status_code, "body": response.text[:200]}


@tools_bp.route("/hello")
def hello():
    name = request.args.get("name", "student")
    return f"<h1>Hello, {escape(name)}!</h1>"


@tools_bp.route("/render")
def render():
    name = request.args.get("name", "student")
    return render_template_string("Hi {{ name }}", name=name)


@tools_bp.route("/go")
def go():
    next_url = request.args.get("next", "/")
    return redirect(next_url)
