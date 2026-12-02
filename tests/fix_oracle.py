"""A scripted "perfect fixer" for the practice app, used to test the Phase 3 pipeline offline.

`oracle_responder` plays the LLM's part: it reads the fix prompt, works out
which planted issue it is about, and returns the textbook fix as edits, the
same way a good model would. It works on whatever the code looks like now,
so it also works in cumulative mode after earlier fixes.

`BAD_FIXES` are deliberately wrong fixes that the gates must reject.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

FIXTURE = Path(__file__).parent / "fixtures" / "vuln_flask_app"
EXPECTED = json.loads((FIXTURE / "expected.json").read_text())["expected"]

FILE_BLOCK = re.compile(r'<file path="([^"]+)">\n(.*?)\n</file>', re.DOTALL)
LINE_PREFIX = re.compile(r"^\s*\d+ \| ?", re.MULTILINE)


def prompt_files(prompt: str) -> dict[str, str]:
    """The current project files, rebuilt from the numbered listing in the prompt."""
    files = {}
    for path, body in FILE_BLOCK.findall(prompt.split("Your previous fix was REJECTED")[0]):
        if path.endswith(".py"):
            files[path] = LINE_PREFIX.sub("", body)
    return files


def prompt_issue(prompt: str) -> str:
    """Which expected issue id the prompt asks about (nearest planted issue in that file + CWE family)."""
    from securecodeai.cwe import cwe_cluster

    file = re.search(r"- Location: (\S+) line (\d+)", prompt)
    cwe = re.search(r"- CWE: (CWE-\d+)", prompt)
    assert file and cwe, "not a fix prompt"
    path, line = file.group(1), int(file.group(2))
    candidates = [e for e in EXPECTED if e["file"] == path and cwe_cluster(e["cwe"]) == cwe_cluster(cwe.group(1))]
    assert candidates, f"no planted issue for {path}:{line} {cwe.group(1)}"
    return min(candidates, key=lambda e: abs(e["line"] - line))["id"]


# --- small text helpers ------------------------------------------------------------------------


def add_import(text: str, statement: str) -> str:
    if statement in text.splitlines():
        return text
    lines = text.splitlines()
    first = next(i for i, line in enumerate(lines) if line.startswith(("import ", "from ")))
    return "\n".join(lines[:first] + [statement] + lines[first:])


def add_flask_name(text: str, name: str) -> str:
    match = re.search(r"^from flask import (.+)$", text, re.MULTILINE)
    names = [n.strip() for n in match.group(1).split(",")]
    if name in names:
        return text
    new = "from flask import " + ", ".join(sorted(names + [name], key=str.lower))
    return text[: match.start()] + new + text[match.end() :]


def add_after(text: str, anchor: str, block: str) -> str:
    if block.strip().splitlines()[0] in text:
        return text
    return text.replace(anchor, anchor + "\n" + block, 1)


def sub(text: str, old: str, new: str) -> str:
    return text.replace(old, new, 1) if old in text else text


TOOLS_ANCHOR = 'tools_bp = Blueprint("tools", __name__)'

SAFE_ARITHMETIC = '''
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
'''

VALIDATED_URL = """
ALLOWED_PREVIEW_HOSTS = {"docs.python.org", "flask.palletsprojects.com"}


def validated_preview_url(url):
    parsed = urlparse(url or "")
    if parsed.scheme != "https" or parsed.hostname not in ALLOWED_PREVIEW_HOSTS:
        abort(400)
    return parsed.geturl()
"""

SAFE_REDIRECT = """
def safe_redirect_target(target):
    parsed = urlparse(target or "/")
    if parsed.scheme or parsed.netloc or not (target or "/").startswith("/") or "\\\\" in (target or ""):
        return "/"
    return target
"""

LOGIN_CONCAT = """    password_hash = hashlib.sha256(password.encode()).hexdigest()
    conn = get_connection()
    query = "SELECT * FROM users WHERE username = '" + username + "' AND password_hash = '" + password_hash + "'"
    user = conn.execute(query).fetchone()
    if user is None:"""

LOGIN_CHECKED = """    user = get_user_by_name(username)
    if user is None or not check_password_hash(user["password_hash"], password):"""

CURRENT_USER = """
def current_username():
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    except jwt.InvalidTokenError:
        abort(401)
    return claims["sub"]
"""


def _password_hashing(files: dict[str, str]) -> dict[str, str]:
    text = files["auth.py"]
    text = add_import(text, "from werkzeug.security import check_password_hash, generate_password_hash")
    text = sub(
        text,
        "    password_hash = hashlib.sha256(password.encode()).hexdigest()\n    create_user(username, password_hash)",
        "    create_user(username, generate_password_hash(password))",
    )
    text = sub(text, LOGIN_CONCAT, LOGIN_CHECKED)
    return {"auth.py": text}


def fix_for(issue: str, files: dict[str, str]) -> dict[str, str]:
    """New contents for the files the textbook fix of `issue` changes."""
    app, auth, db = files.get("app.py", ""), files.get("auth.py", ""), files.get("db.py", "")
    filez, tools = files.get("files.py", ""), files.get("tools.py", "")

    if issue == "hardcoded-secret-key":
        text = add_import(app, "import os")
        return {
            "app.py": sub(text, 'app.secret_key = "super-secret-key-123"', 'app.secret_key = os.environ["SECRET_KEY"]')
        }
    if issue == "flask-debug-mode":
        return {"app.py": sub(app, "debug=True", "debug=False")}
    if issue == "bind-all-interfaces":
        return {"app.py": sub(app, 'host="0.0.0.0"', 'host="127.0.0.1"')}

    if issue == "jwt-no-signature-check":
        text = add_after(auth, 'auth_bp = Blueprint("auth", __name__)', 'JWT_SECRET = "jwt-secret"')
        text = sub(text, '        "jwt-secret",\n', "        JWT_SECRET,\n")
        text = sub(
            text,
            'jwt.decode(token, options={"verify_signature": False})',
            'jwt.decode(token, JWT_SECRET, algorithms=["HS256"])',
        )
        return {"auth.py": text}
    if issue == "hardcoded-jwt-secret":
        text = add_import(auth, "import os")
        if 'JWT_SECRET = "jwt-secret"' in text:
            text = sub(text, 'JWT_SECRET = "jwt-secret"', 'JWT_SECRET = os.environ["JWT_SECRET"]')
        else:
            text = sub(text, '        "jwt-secret",\n', '        os.environ["JWT_SECRET"],\n')
        return {"auth.py": text}
    if issue in ("weak-hash-register", "weak-hash-login"):
        return _password_hashing(files)
    if issue == "sqli-login-concat":
        old = (
            """    query = "SELECT * FROM users WHERE username = '" + username + "' AND password_hash = '" """
            """+ password_hash + "'"\n    user = conn.execute(query).fetchone()"""
        )
        new = (
            '    user = conn.execute(\n        "SELECT * FROM users WHERE username = ? AND password_hash = ?", '
            "(username, password_hash)\n    ).fetchone()"
        )
        return {"auth.py": sub(auth, old, new)}
    if issue == "sqli-helper-fstring":
        return {
            "db.py": sub(
                db,
                """cursor.execute(f"SELECT * FROM users WHERE username = '{username}'")""",
                'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))',
            )
        }

    if issue == "pickle-request-data":
        text = sub(filez, "import pickle", "import json")
        return {"files.py": sub(text, "pickle.loads(request.data)", "json.loads(request.data)")}
    if issue == "yaml-unsafe-load":
        return {"files.py": sub(filez, "yaml.load(request.data, Loader=yaml.Loader)", "yaml.safe_load(request.data)")}
    if issue == "path-traversal-download":
        text = add_flask_name(add_flask_name(filez, "abort"), "send_from_directory")
        text = add_import(text, "from werkzeug.utils import secure_filename")
        text = sub(
            text,
            '    filename = request.args.get("name")\n    path = os.path.join(UPLOAD_DIR, filename)\n'
            '    with open(path, "rb") as f:\n        return f.read()',
            '    filename = secure_filename(request.args.get("name", ""))\n    if not filename:\n        abort(400)\n'
            "    return send_from_directory(UPLOAD_DIR, filename)",
        )
        return {"files.py": text}
    if issue == "idor-read-note":
        text = add_flask_name(filez, "abort")
        text = add_import(text, "import jwt")
        secret = "from auth import JWT_SECRET" if "JWT_SECRET =" in auth else None
        text = (
            add_import(text, secret)
            if secret
            else add_after(text, 'UPLOAD_DIR = "uploads"', 'JWT_SECRET = "jwt-secret"')
        )
        text = add_after(text, 'UPLOAD_DIR = "uploads"', CURRENT_USER)
        text = sub(
            text,
            "    note = get_note(note_id)\n    return jsonify(dict(note))",
            '    note = get_note(note_id)\n    if note is None or note["owner"] != current_username():\n'
            "        abort(404)\n    return jsonify(dict(note))",
        )
        return {"files.py": text}

    if issue == "eval-calc":
        text = add_import(add_import(add_flask_name(tools, "abort"), "import operator"), "import ast")
        text = add_after(text, TOOLS_ANCHOR, SAFE_ARITHMETIC)
        text = sub(
            text,
            '    return {"result": eval(expression)}',
            '    try:\n        return {"result": safe_arithmetic(expression)}\n'
            "    except (ValueError, SyntaxError, ZeroDivisionError):\n        abort(400)",
        )
        return {"tools.py": text}
    if issue == "ssti-render":
        return {
            "tools.py": sub(
                tools,
                '    template = request.args.get("template", "Hi {{ name }}")\n'
                '    return render_template_string(template, name="student")',
                '    return render_template_string("Hi {{ name }}", name=request.args.get("name", "student"))',
            )
        }
    if issue == "command-injection-ping":
        text = add_import(add_import(add_flask_name(tools, "abort"), "import subprocess"), "import ipaddress")
        text = sub(
            text,
            '    host = request.args.get("host", "127.0.0.1")\n    result = os.popen(f"ping -c 1 {host}").read()\n'
            '    return {"output": result}',
            '    try:\n        host = ipaddress.ip_address(request.args.get("host", "127.0.0.1"))\n'
            "    except ValueError:\n        abort(400)\n"
            '    result = subprocess.run(["ping", "-c", "1", str(host)], capture_output=True, text=True, timeout=5)\n'
            '    return {"output": result.stdout}',
        )
        return {"tools.py": text}
    if issue == "ssrf-preview":
        text = add_import(add_flask_name(tools, "abort"), "from urllib.parse import urlparse")
        text = add_after(text, TOOLS_ANCHOR, VALIDATED_URL)
        return {
            "tools.py": sub(
                text, '    url = request.args.get("url")', '    url = validated_preview_url(request.args.get("url"))'
            )
        }
    if issue == "xss-hello":
        text = add_import(tools, "from markupsafe import escape")
        return {"tools.py": sub(text, 'return f"<h1>Hello, {name}!</h1>"', 'return f"<h1>Hello, {escape(name)}!</h1>"')}
    if issue == "open-redirect-go":
        text = add_import(tools, "from urllib.parse import urlparse")
        text = add_after(text, TOOLS_ANCHOR, SAFE_REDIRECT)
        return {"tools.py": sub(text, "return redirect(next_url)", "return redirect(safe_redirect_target(next_url))")}
    raise AssertionError(f"oracle has no fix for {issue}")


def as_response(files: dict[str, str], new: dict[str, str], explanation: str, fixed: bool = True) -> dict:
    edits = [
        {"file": path, "search": files[path], "replace": text} for path, text in new.items() if files[path] != text
    ]
    return {"explanation": explanation, "edits": edits, "fixed": fixed}


def oracle_responder(system: str, user: str) -> dict:
    files = prompt_files(user)
    issue = prompt_issue(user)
    return as_response(files, fix_for(issue, files), f"textbook fix for {issue}")


# --- deliberately bad fixes ------------------------------------------------------------------------


def bad_fix(kind: str, files: dict[str, str]) -> dict[str, str]:
    tools = files["tools.py"]
    if kind == "nosec":  # hide eval from the scanners instead of removing it
        return {"tools.py": sub(tools, "eval(expression)}", "eval(expression)}  # nosec B307")}
    if kind == "weak-validator":  # silences the scanner (name looks like a sanitizer) but still allows 127.0.0.1
        text = add_import(add_flask_name(tools, "abort"), "from urllib.parse import urlparse")
        text = add_after(
            text,
            TOOLS_ANCHOR,
            '\ndef validated_preview_url(url):\n    if "169.254.169.254" in (url or ""):\n        abort(400)\n'
            "    return url\n",
        )
        return {
            "tools.py": sub(
                text, '    url = request.args.get("url")', '    url = validated_preview_url(request.args.get("url"))'
            )
        }
    if kind == "delete-route":  # "fixes" eval by deleting the calculator
        return {
            "tools.py": sub(
                tools,
                '@tools_bp.route("/calc")\ndef calc():\n    expression = request.args.get("expr")\n'
                '    return {"result": eval(expression)}\n\n\n',
                "",
            )
        }
    if kind == "literal-eval":  # safe, but breaks the calculator (literal_eval can't do 2*3+4)
        text = add_import(tools, "import ast")
        return {"tools.py": sub(text, "eval(expression)}", "ast.literal_eval(expression)}")}
    raise AssertionError(kind)


def bad_then_good(kind: str):
    """A responder that gives a bad fix first, then the textbook fix once it gets feedback."""

    def respond(system: str, user: str) -> dict:
        files = prompt_files(user)
        if "Your previous fix was REJECTED" in user:
            issue = prompt_issue(user)
            return as_response(files, fix_for(issue, files), "second try: textbook fix")
        return as_response(files, bad_fix(kind, files), f"bad fix: {kind}")

    return respond


# --- replays of real Gemini fixes (gemini-3.5-flash-lite, first live run, 2 Dec 2026) -------------
# Copied from scai-fixes/report.json of that run, so these exact cases stay covered by tests.

GEMINI_SECRET_KEY_FALLBACK = [  # attempt 1: keeps the old secret as a fallback (still hard-coded)
    {"file": "app.py", "search": "import os", "replace": "import os"},
    {
        "file": "app.py",
        "search": 'app = Flask(__name__)\napp.secret_key = "super-secret-key-123"',
        "replace": 'app = Flask(__name__)\napp.secret_key = os.environ.get("SECRET_KEY", "super-secret-key-123")',
    },
]
GEMINI_SECRET_KEY = [  # attempts 2 and 3: "add import os" written as search == replace
    {"file": "app.py", "search": "import os", "replace": "import os"},
    {
        "file": "app.py",
        "search": 'app.secret_key = "super-secret-key-123"',
        "replace": 'app.secret_key = os.environ["SECRET_KEY"]',
    },
]
GEMINI_SSRF_INLINE_CHECK = [  # correct allow-list, written inline (Semgrep's taint rule can't see it)
    {
        "file": "tools.py",
        "search": "import requests\n",
        "replace": "import requests\nfrom urllib.parse import urlparse\n",
    },
    {
        "file": "tools.py",
        "search": '    url = request.args.get("url")\n    response = requests.get(url, timeout=5)',
        "replace": '    url = request.args.get("url")\n'
        "    parsed = urlparse(url)\n"
        '    if parsed.scheme not in ("http", "https") or parsed.netloc not in ("example.com", "www.example.com"):\n'
        '        return {"error": "invalid or forbidden url"}, 400\n'
        "    response = requests.get(url, timeout=5)",
    },
]
GEMINI_REDIRECT_REMOVED_API = [  # attempt 1: werkzeug.urls.url_parse no longer exists (removed in Werkzeug 3)
    {
        "file": "tools.py",
        "search": "import requests\n",
        "replace": "import requests\nfrom werkzeug.urls import url_parse\n",
    },
    {
        "file": "tools.py",
        "search": "    return redirect(next_url)",
        "replace": '    if url_parse(next_url).netloc:\n        next_url = "/"\n    return redirect(next_url)',
    },
]
GEMINI_REDIRECT_INLINE_CHECK = [  # attempts 2 and 3: correct, inline
    {
        "file": "tools.py",
        "search": "import requests\n",
        "replace": "import requests\nfrom urllib.parse import urlparse\n",
    },
    {
        "file": "tools.py",
        "search": '    next_url = request.args.get("next", "/")\n    return redirect(next_url)',
        "replace": '    next_url = request.args.get("next", "/")\n    parsed = urlparse(next_url)\n'
        '    if parsed.netloc or parsed.scheme:\n        next_url = "/"\n    return redirect(next_url)',
    },
]


def replay(*attempts: list[dict]):
    """A responder that returns these recorded edits, one set per attempt (the last one repeats)."""
    calls = {"n": 0}

    def respond(system: str, user: str) -> dict:
        edits = attempts[min(calls["n"], len(attempts) - 1)]
        calls["n"] += 1
        return {"explanation": "replayed Gemini fix", "edits": edits, "fixed": True}

    return respond
