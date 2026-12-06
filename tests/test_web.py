"""Phase 6: the demo page's server and API (no AI, no Docker)."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest
from test_bench_experiments import app_at, detection

from securecodeai.bench.generate import iter_apps
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.web import api
from securecodeai.web.server import make_server

EXAMPLE = (
    "import sqlite3\n\n"
    "def find(name):\n"
    '    return sqlite3.connect("a.db").execute(f"SELECT * FROM t WHERE n = \'{name}\'")\n'
)


@pytest.fixture
def bench(tmp_path):
    root = tmp_path / "benchmark"
    attacked = app_at(root, "Wiki")
    attacked.write_json("detection.json", detection(True, 1))
    app_at(root, "Login", secure=True, attacked=False)
    figures = root / "results" / "figures"
    figures.mkdir(parents=True)
    (figures / "fixing_secure.png").write_bytes(b"\x89PNG fake")
    return root


@pytest.fixture
def server(bench):
    httpd = make_server(bench, "127.0.0.1", 0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def fetch(url: str, body: dict | None = None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status, response.headers.get("Content-Type"), response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers.get("Content-Type"), error.read()


def test_the_page_and_its_files_are_served(server):
    status, kind, body = fetch(server + "/")
    assert status == 200 and kind.startswith("text/html") and b"Every fix gets attacked" in body
    assert b"Drag to turn it" not in body  # the chamber still turns; the hint text is gone
    for name in ("styles.css", "app.js", "chamber.js", "charts.js"):
        assert fetch(f"{server}/static/{name}")[0] == 200


def test_the_api_lists_and_explains_apps(server):
    status, _, body = fetch(server + "/api/apps")
    apps = json.loads(body)
    assert status == 200 and {a["scenario"] for a in apps} == {"Wiki", "Login"}
    wiki = next(a for a in apps if a["scenario"] == "Wiki")
    assert wiki["attacks"] == ["test_exploit_sec_test_xss"] and wiki["scanned"]
    assert wiki["weaknesses"] == [{"key": "xss", "label": "Cross-site scripting"}]
    status, _, body = fetch(f"{server}/api/app?id={wiki['id']}")
    detail = json.loads(body)
    assert status == 200 and detail["truth"]["exploited"] and detail["code"].startswith("from flask")
    summary = json.loads(fetch(server + "/api/summary")[2])
    assert summary["apps"][0]["apps"] == 2
    figures = json.loads(fetch(server + "/api/figures")[2])
    assert figures["figures"] == ["fixing_secure"] and figures["base"] == "/results/figures/"
    assert fetch(server + "/results/figures/fixing_secure.png")[0] == 200


def test_nothing_outside_the_page_and_the_results_can_be_read(server):
    for path in ("/static/../server.py", "/results/../meta.json", "/results/../../../etc/passwd"):
        assert fetch(server + path.replace("..", "%2e%2e"))[0] == 404
    assert fetch(server + "/api/app?id=../../etc")[0] == 404
    assert fetch(server + "/api/app?id=gemini/none")[0] == 404


def test_scanning_pasted_code_never_runs_it(server, tmp_path):
    marker = tmp_path / "ran.txt"
    code = EXAMPLE + f"\nopen({str(marker)!r}, 'w').write('ran')\n"
    status, _, body = fetch(server + "/api/scan", {"code": code, "ai": False})
    result = json.loads(body)
    assert status == 200 and not marker.exists()
    assert any(i["cwe"] == "CWE-89" for i in result["issues"])
    assert json.loads(fetch(server + "/api/scan", {"code": "  "})[2])["error"]


def test_fixing_needs_the_ai(monkeypatch):
    monkeypatch.setattr(api, "ai_client", lambda: (None, "no key"))
    assert "isn't set up" in api.fix_code(EXAMPLE, "anything")["error"]


def test_fixing_pasted_code_with_a_scripted_ai(monkeypatch):
    from securecodeai.llm.fake import FakeLLMClient

    scan = api.scan_code(EXAMPLE)
    issue = next(i for i in scan["issues"] if i["cwe"] == "CWE-89")
    search = "execute(f\"SELECT * FROM t WHERE n = '{name}'\")"
    replace = 'execute("SELECT * FROM t WHERE n = ?", (name,))'
    fix = {
        "explanation": "use a parameter",
        "fixed": True,
        "edits": [{"file": "app.py", "search": search, "replace": replace}],
    }
    monkeypatch.setattr(api, "ai_client", lambda: (FakeLLMClient({"FixResponse": fix}), None))
    result = api.fix_code(EXAMPLE, issue["id"])
    assert result["status"] in ("verified-static", "unverified", "verified")
    assert "(name,)" in result["fixed_code"]
    gates = {g["gate"]: g["status"] for g in result["attempts"][0]["gates"]}
    assert gates["apply"] == "passed" and gates["honest"] == "passed"


def test_list_apps_reads_every_app(bench):
    assert len(api.list_apps(bench)) == len(list(iter_apps(bench)))
    assert api.app_detail(bench, "../outside") is None
    assert isinstance(Path(api.__file__), Path)


def test_the_page_says_which_ai_answers(monkeypatch):
    from securecodeai.llm.router import AutoClient

    monkeypatch.setattr(api, "ai_client", lambda: (None, "no key"))
    assert api.models() == {"auto": False, "models": [], "reason": "no key"}

    fixed = FakeLLMClient({}, model="gemini-pinned")
    monkeypatch.setattr(api, "ai_client", lambda: (fixed, None))
    assert api.models()["current"] == "gemini-pinned" and not api.models()["auto"]

    auto = AutoClient(lambda m: FakeLLMClient({}, model=m), candidates=["gemini-3.6-flash", "gemini-3.5-flash-lite"])
    monkeypatch.setattr(api, "ai_client", lambda: (auto, None))
    info = api.models()
    assert info["auto"] and info["current"] == "gemini-3.6-flash"
    assert [row["model"] for row in info["models"]] == ["gemini-3.6-flash", "gemini-3.5-flash-lite"]
    assert api.status()["auto"]


def test_a_scan_reports_each_tool_and_its_timing():
    result = api.scan_code(EXAMPLE)
    names = {t["name"] for t in result["tools"]}
    assert {"bandit", "semgrep"} <= names
    assert all("seconds" in t and "findings" in t for t in result["tools"])
    assert result["ai_requests"] == 0 and result["ai_models"] == {}
