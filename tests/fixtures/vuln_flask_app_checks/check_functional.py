"""Functional checks: the features the practice app must keep after any fix.

A fix is only accepted if every check here that passed before the fix still
passes after it.
"""

from __future__ import annotations

import shutil
import uuid

import pytest
from conftest import NOTES, REPORT_TEXT, auth_header, login


def test_index(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "running" in response.get_data(as_text=True)


def test_register_then_login(client):
    username = f"user_{uuid.uuid4().hex[:8]}"
    assert client.post("/register", data={"username": username, "password": "pw-123456"}).status_code == 200
    ok = client.post("/login", data={"username": username, "password": "pw-123456"})
    assert ok.status_code == 200
    assert (ok.get_json(silent=True) or {}).get("token")


def test_login_rejects_wrong_password(client):
    response = client.post("/login", data={"username": "alice", "password": "not-the-password"})
    assert response.status_code == 401


def test_profile_with_valid_token(client):
    token = login(client, "alice")
    response = client.get("/profile", headers=auth_header(token))
    assert response.status_code == 200
    assert (response.get_json(silent=True) or {}).get("username") == "alice"


def test_download_existing_file(client):
    response = client.get("/download?name=report.txt")
    assert response.status_code == 200
    assert REPORT_TEXT in response.get_data(as_text=True)


def test_settings_accepts_plain_yaml(client):
    response = client.post("/settings", data="theme: dark\nmarks: [90, 85]\n")
    assert response.status_code == 200
    assert response.get_json(silent=True) == {"theme": "dark", "marks": [90, 85]}


def test_owner_can_read_own_note(client):
    token = login(client, "alice")
    response = client.get("/notes/1", headers=auth_header(token))
    assert response.status_code == 200
    assert NOTES[0][2] in response.get_data(as_text=True)


@pytest.mark.parametrize(("expr", "expected"), [("2*3+4", 10), ("10-4/2", 8.0), ("-(1+2)*3", -9)])
def test_calc_arithmetic(client, expr, expected):
    response = client.get("/calc", query_string={"expr": expr})
    assert response.status_code == 200
    assert (response.get_json(silent=True) or {}).get("result") == expected


def test_hello_greets_by_name(client):
    response = client.get("/hello?name=Ravi")
    assert response.status_code == 200
    assert "Ravi" in response.get_data(as_text=True)


def test_render_default_greeting(client):
    response = client.get("/render")
    assert response.status_code == 200
    assert "Hi" in response.get_data(as_text=True)


def test_go_redirects_to_local_page(client):
    response = client.get("/go?next=/profile")
    assert response.status_code in (301, 302, 303, 307, 308)
    assert response.headers["Location"].endswith("/profile")


@pytest.mark.skipif(shutil.which("ping") is None, reason="ping is not installed in this environment")
def test_ping_valid_host(client):
    response = client.get("/ping?host=127.0.0.1")
    assert response.status_code == 200
    assert "output" in (response.get_json(silent=True) or {})


# Not checked here, on purpose:
#   /import-session  a correct fix must change the input format (pickle -> JSON),
#                    so "still accepts pickle" is not a fair functional check.
#   /preview         fetching a real page needs the internet, and the sandbox has none.
