"""Phase 6: the demo page's local web server (`securecodeai serve`).

Python's own http.server: no extra dependencies (FastAPI's current releases need a newer
opentelemetry than Semgrep allows, so it would break the scanner). It listens on
127.0.0.1 only, serves the page, the benchmark's result files (results/ folders only)
and a small JSON API backed by web/api.py.
"""

from __future__ import annotations

import json
import mimetypes
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from securecodeai.web import api

STATIC = Path(__file__).parent / "static"
MAX_BODY = 1_000_000


def make_handler(root: Path):
    root = root.resolve()

    class Handler(BaseHTTPRequestHandler):
        server_version = "SecureCodeAI"

        def log_message(self, format, *args):  # quiet: the terminal stays readable
            return

        # --- helpers -------------------------------------------------------------------
        def _send(self, status: int, body: bytes, content_type: str) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data, status: int = 200) -> None:
            self._send(status, json.dumps(data, default=str).encode(), "application/json; charset=utf-8")

        def _file(self, path: Path) -> None:
            if not path.is_file():
                self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                return
            kind = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
            if kind.startswith("text/") or kind in ("application/javascript", "image/svg+xml", "application/json"):
                kind += "; charset=utf-8"
            self._send(200, path.read_bytes(), kind)

        def _samples(self, query: dict) -> list[int] | None:
            values = [int(v) for v in query.get("sample", []) if v.isdigit()]
            return values or None

        # --- routes --------------------------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802 (http.server's naming)
            url = urlparse(self.path)
            query = parse_qs(url.query)
            path = url.path
            try:
                if path in ("/", "/index.html"):
                    self._file(STATIC / "index.html")
                elif path.startswith("/static/"):
                    name = path.removeprefix("/static/")
                    target = (STATIC / name).resolve()
                    if STATIC.resolve() not in target.parents:
                        self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                    else:
                        self._file(target)
                elif path.startswith("/results/"):
                    target = (root / "results" / path.removeprefix("/results/")).resolve()
                    if (root / "results").resolve() not in target.parents:
                        self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
                    else:
                        self._file(target)
                elif path == "/api/status":
                    self._json({**api.status(), "root": str(root)})
                elif path == "/api/models":
                    self._json(api.models())
                elif path == "/api/summary":
                    self._json(api.summary(root, self._samples(query)))
                elif path == "/api/confidence":
                    self._json(api.confidence(root))
                elif path == "/api/apps":
                    self._json(api.list_apps(root))
                elif path == "/api/app":
                    detail = api.app_detail(root, (query.get("id") or [""])[0])
                    if detail is None:
                        self._json({"error": "no such app"}, HTTPStatus.NOT_FOUND)
                    else:
                        self._json(detail)
                elif path == "/api/figures":
                    chosen = (query.get("set") or [""])[0]
                    sets = {"": root / "results"} | {
                        p.name: p for p in sorted((root / "results").glob("sample*")) if p.is_dir()
                    }
                    folder = sets.get(chosen, sets[""]) / "figures"
                    names = sorted(p.stem for p in folder.glob("*.png")) if folder.is_dir() else []
                    base = "/results/" + (f"{chosen}/" if chosen in sets and chosen else "") + "figures/"
                    self._json({"sets": [k for k in sets if k], "base": base, "figures": names})
                else:
                    self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:  # the page shows the message instead of a dead request
                self._json({"error": f"{type(exc).__name__}: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._json({"error": "request too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
                return
            try:
                body = json.loads(self.rfile.read(length) or b"{}")
            except json.JSONDecodeError:
                self._json({"error": "send JSON"}, HTTPStatus.BAD_REQUEST)
                return
            path = urlparse(self.path).path
            try:
                if path == "/api/scan":
                    self._json(api.scan_code(str(body.get("code", "")), bool(body.get("ai"))))
                elif path == "/api/fix":
                    self._json(
                        api.fix_code(str(body.get("code", "")), str(body.get("issue", "")), bool(body.get("ai")))
                    )
                else:
                    self._json({"error": "not found"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._json({"error": f"{type(exc).__name__}: {exc}"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    return Handler


def make_server(root: Path, host: str = "127.0.0.1", port: int = 8765) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), make_handler(root))
