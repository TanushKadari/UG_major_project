# Semgrep rule tests for web.yaml (see injection.py for the annotation format).
import os
import pickle

import requests
import yaml
from flask import Blueprint, escape, jsonify, redirect, render_template, request
from werkzeug.utils import secure_filename

bp = Blueprint("t", __name__)


def path_examples():
    name = request.args.get("name")
    # ruleid: scai-path-traversal
    open(os.path.join("uploads", name))
    # ok: scai-path-traversal
    open(os.path.join("uploads", secure_filename(name)))
    # ok: scai-path-traversal
    open("uploads/fixed.txt")


def ssrf_examples():
    url = request.args.get("url")
    # ruleid: scai-ssrf
    requests.get(url, timeout=5)
    # ok: scai-ssrf
    requests.get(validated_url(url), timeout=5)
    # ok: scai-ssrf
    requests.get("https://example.com/api", timeout=5)


@bp.route("/hello")
def hello():
    name = request.args.get("name")
    # ruleid: scai-xss-formatted-response
    return f"<p>Hello {name}</p>"


@bp.route("/hello-safe")
def hello_safe():
    name = request.args.get("name")
    # ok: scai-xss-formatted-response
    return f"<p>Hello {escape(name)}</p>"


@bp.route("/hello-template")
def hello_template():
    # ok: scai-xss-formatted-response
    return render_template("hello.html", name=request.args.get("name"))


@bp.route("/json")
def as_json():
    # ok: scai-xss-formatted-response
    return jsonify({"name": request.args.get("name")})


def redirect_examples():
    target = request.args.get("next")
    # ruleid: scai-open-redirect
    redirect(target)
    # ok: scai-open-redirect
    redirect(safe_redirect_target(target))
    # ok: scai-open-redirect
    redirect("/dashboard")


def deserialization_examples():
    # ruleid: scai-insecure-deserialization-request
    pickle.loads(request.data)
    # ruleid: scai-insecure-deserialization-request
    yaml.load(request.data, Loader=yaml.Loader)
    # ok: scai-insecure-deserialization-request
    yaml.safe_load(request.data)


def validated_url(url):
    return url


def safe_redirect_target(url):
    return url
