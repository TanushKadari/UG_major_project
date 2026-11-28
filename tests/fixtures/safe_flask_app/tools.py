import ast
import ipaddress
import operator
import subprocess
from urllib.parse import urlparse

import requests
from flask import Blueprint, abort, redirect, render_template_string, request
from markupsafe import escape

tools_bp = Blueprint("tools", __name__)

ALLOWED_PREVIEW_HOSTS = {"docs.python.org", "flask.palletsprojects.com"}
_OPERATORS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.USub: operator.neg,
}


def safe_arithmetic(expression):
    """Evaluate + - * / on numbers only, by walking the syntax tree."""

    def evaluate(node):
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _OPERATORS:
            return _OPERATORS[type(node.op)](evaluate(node.left), evaluate(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPERATORS:
            return _OPERATORS[type(node.op)](evaluate(node.operand))
        raise ValueError("unsupported expression")

    return evaluate(ast.parse(expression, mode="eval"))


def validated_preview_url(url):
    parsed = urlparse(url or "")
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_PREVIEW_HOSTS:
        abort(400)
    return parsed.geturl()


def safe_redirect_target(target):
    parsed = urlparse(target or "/")
    if parsed.scheme or parsed.netloc or not (target or "/").startswith("/"):
        return "/"
    return target


@tools_bp.route("/ping")
def ping():
    try:
        host = ipaddress.ip_address(request.args.get("host", "127.0.0.1"))
    except ValueError:
        abort(400)
    result = subprocess.run(
        ["/bin/ping", "-c", "1", str(host)], capture_output=True, text=True, timeout=5
    )
    return {"output": result.stdout}


@tools_bp.route("/calc")
def calc():
    try:
        return {"result": safe_arithmetic(request.args.get("expr", "0"))}
    except (ValueError, SyntaxError, ZeroDivisionError):
        abort(400)


@tools_bp.route("/preview")
def preview():
    url = validated_preview_url(request.args.get("url"))
    response = requests.get(url, timeout=5)
    return {"status": response.status_code, "body": response.text[:200]}


@tools_bp.route("/hello")
def hello():
    name = request.args.get("name", "student")
    return f"<h1>Hello, {escape(name)}!</h1>"


@tools_bp.route("/render")
def render():
    return render_template_string("Hi {{ name }}", name=request.args.get("name", "student"))


@tools_bp.route("/go")
def go():
    return redirect(safe_redirect_target(request.args.get("next", "/")))
