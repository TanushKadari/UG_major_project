# DELIBERATELY VULNERABLE TEST FIXTURE. Never deploy this code.
import os

import requests
from flask import Blueprint, redirect, render_template_string, request

tools_bp = Blueprint("tools", __name__)


@tools_bp.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    result = os.popen(f"ping -c 1 {host}").read()
    return {"output": result}


@tools_bp.route("/calc")
def calc():
    expression = request.args.get("expr")
    return {"result": eval(expression)}


@tools_bp.route("/preview")
def preview():
    url = request.args.get("url")
    response = requests.get(url, timeout=5)
    return {"status": response.status_code, "body": response.text[:200]}


@tools_bp.route("/hello")
def hello():
    name = request.args.get("name", "student")
    return f"<h1>Hello, {name}!</h1>"


@tools_bp.route("/render")
def render():
    template = request.args.get("template", "Hi {{ name }}")
    return render_template_string(template, name="student")


@tools_bp.route("/go")
def go():
    next_url = request.args.get("next", "/")
    return redirect(next_url)
