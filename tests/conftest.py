import os
from pathlib import Path

import pytest
import requests

FIXTURES = Path(__file__).parent / "fixtures"
VULN_APP = FIXTURES / "vuln_flask_app"
SAFE_APP = FIXTURES / "safe_flask_app"


def _pypi_reachable() -> bool:
    if os.environ.get("SCAI_OFFLINE") == "1":
        return False
    try:
        return requests.head("https://pypi.org/pypi/flask/json", timeout=5).status_code < 500
    except requests.RequestException:
        return False


_ONLINE = _pypi_reachable()


def pytest_collection_modifyitems(config, items):
    if _ONLINE:
        return
    skip = pytest.mark.skip(reason="PyPI not reachable (or SCAI_OFFLINE=1)")
    for item in items:
        if "network" in item.keywords:
            item.add_marker(skip)


@pytest.fixture(scope="session")
def vuln_app() -> Path:
    return VULN_APP


@pytest.fixture(scope="session")
def safe_app() -> Path:
    return SAFE_APP
