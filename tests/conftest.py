import os
from pathlib import Path

import pytest
import requests

FIXTURES = Path(__file__).parent / "fixtures"
VULN_APP = FIXTURES / "vuln_flask_app"
SAFE_APP = FIXTURES / "safe_flask_app"
VULN_CHECKS = FIXTURES / "vuln_flask_app_checks"

# The fixtures are example apps and their attack checks, not tests of SecureCodeAI.
# (vuln_flask_app_checks has its own conftest.py, run by the sandbox.)
collect_ignore_glob = ["fixtures/*"]


def _pypi_reachable() -> bool:
    if os.environ.get("SCAI_OFFLINE") == "1":
        return False
    try:
        return requests.head("https://pypi.org/pypi/flask/json", timeout=5).status_code < 500
    except requests.RequestException:
        return False


_ONLINE = _pypi_reachable()


def sandbox_image() -> str:
    from securecodeai.fixing.sandbox import DEFAULT_IMAGE

    return os.environ.get("SCAI_SANDBOX_IMAGE", DEFAULT_IMAGE)


def _docker_unavailable() -> str | None:
    from securecodeai.fixing.sandbox import DockerSandbox

    return DockerSandbox(image=sandbox_image()).unavailable_reason()


def pytest_collection_modifyitems(config, items):
    if not _ONLINE:
        skip = pytest.mark.skip(reason="PyPI not reachable (or SCAI_OFFLINE=1)")
        for item in items:
            if "network" in item.keywords:
                item.add_marker(skip)
    if any("docker" in item.keywords for item in items):
        reason = _docker_unavailable()
        if reason:
            skip_docker = pytest.mark.skip(reason=f"Docker sandbox unavailable: {reason}")
            for item in items:
                if "docker" in item.keywords:
                    item.add_marker(skip_docker)


@pytest.fixture(scope="session")
def vuln_app() -> Path:
    return VULN_APP


@pytest.fixture(scope="session")
def safe_app() -> Path:
    return SAFE_APP


@pytest.fixture(scope="session")
def vuln_checks() -> Path:
    return VULN_CHECKS
