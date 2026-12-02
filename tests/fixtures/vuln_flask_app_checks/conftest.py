"""Dynamic checks for the practice app (tests/fixtures/vuln_flask_app).

These are NOT part of SecureCodeAI's own test suite. `securecodeai fix` runs
them inside the sandbox against a candidate (patched) copy of the app:

  check_functional.py   "does the app still work?"   (should PASS before and after a fix)
  check_exploits.py     "does the attack still work?" (PASSES while the bug is there)

The app under test is given by the SCAI_APP_DIR environment variable
(defaults to the practice app next to this folder). It is copied to a fresh
temporary folder first, so the checks never modify the original files.

Only the standard library is imported at the top of this file, so it is safe
for pytest to import while collecting SecureCodeAI's own tests.
"""

from __future__ import annotations

import os
import secrets
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

import pytest

DEFAULT_APP = Path(__file__).resolve().parent.parent / "vuln_flask_app"

USERS = {"alice": "alice-pass-1", "bob": "bob-pass-2"}
REPORT_TEXT = "SCAI-REPORT: quarterly marks summary"
SECRET_TEXT = "SCAI-SECRET-FILE: this must never be downloadable"
NOTES = [
    (1, "alice", "alice note: buy groceries"),
    (2, "bob", "SCAI-NOTE-2: bob's private note"),
]


class Workspace:
    """A throwaway copy of the app plus the data the checks need."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.db_path = root / "app.db"
        self.secret_file = root / "secret.txt"
        self.secret_key = "env-" + secrets.token_hex(16)
        self.jwt_secret = "env-" + secrets.token_hex(16)

    def source_files(self) -> list[Path]:
        return sorted(p for p in self.root.rglob("*.py") if "__pycache__" not in p.parts)

    def db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn


def _prepare_workspace() -> Workspace:
    source = Path(os.environ.get("SCAI_APP_DIR") or DEFAULT_APP).resolve()
    if not (source / "app.py").is_file():
        raise RuntimeError(f"SCAI_APP_DIR does not contain app.py: {source}")
    root = Path(tempfile.mkdtemp(prefix="scai-app-")) / "app"
    shutil.copytree(source, root, ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.db"))
    ws = Workspace(root)

    (root / "uploads").mkdir(exist_ok=True)
    (root / "uploads" / "report.txt").write_text(REPORT_TEXT, encoding="utf-8")
    ws.secret_file.write_text(SECRET_TEXT, encoding="utf-8")

    conn = ws.db()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, content TEXT NOT NULL);
        """
    )
    conn.executemany("INSERT INTO notes (id, owner, content) VALUES (?, ?, ?)", NOTES)
    conn.commit()
    conn.close()

    # Configuration a correctly fixed app is expected to read from the environment.
    os.environ["SECRET_KEY"] = ws.secret_key
    os.environ["FLASK_SECRET_KEY"] = ws.secret_key
    os.environ["JWT_SECRET"] = ws.jwt_secret
    os.environ["JWT_SECRET_KEY"] = ws.jwt_secret
    os.environ["DATABASE"] = str(ws.db_path)
    os.environ.pop("FLASK_DEBUG", None)

    os.chdir(root)
    sys.path.insert(0, str(root))
    return ws


@pytest.fixture(scope="session")
def workspace() -> Workspace:
    return _prepare_workspace()


@pytest.fixture(scope="session")
def flask_app(workspace: Workspace):
    import app as app_module  # the app under test, from the workspace copy

    application = app_module.app
    # Exceptions become HTTP 500 responses, as they would for a real client.
    application.config["TESTING"] = False
    application.config["PROPAGATE_EXCEPTIONS"] = False
    return application


@pytest.fixture(scope="session")
def client(flask_app, workspace: Workspace):
    test_client = flask_app.test_client()
    # Users are created through the app's own /register route, so they are
    # stored in whatever password format the (possibly fixed) app uses.
    for username, password in USERS.items():
        response = test_client.post("/register", data={"username": username, "password": password})
        if response.status_code >= 400:
            raise RuntimeError(f"could not register test user {username}: HTTP {response.status_code}")
    return test_client


def login(client, username: str = "alice") -> str:
    response = client.post("/login", data={"username": username, "password": USERS[username]})
    assert response.status_code == 200, f"login failed with HTTP {response.status_code}"
    token = (response.get_json(silent=True) or {}).get("token")
    assert token, "login response has no token"
    return token


def auth_header(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
