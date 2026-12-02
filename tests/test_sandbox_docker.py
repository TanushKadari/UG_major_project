"""Docker sandbox tests. Skipped unless Docker and the sandbox image are available.

Locally:  securecodeai sandbox build   (once), then  pytest -m docker
CI builds the image in a separate job and runs these.
"""

from __future__ import annotations

import subprocess

import pytest
from conftest import sandbox_image

from securecodeai.fixing.sandbox import SANDBOX_DIR, DockerSandbox

pytestmark = pytest.mark.docker


def test_sandbox_is_sealed():
    probe = SANDBOX_DIR / "probe"
    run = DockerSandbox(image=sandbox_image()).run_checks(probe / "app", probe / "checks")
    assert run.ok, run.error
    failed = {name: o.message for name, o in run.outcomes.items() if not o.passed}
    assert not failed, failed
    assert len(run.outcomes) >= 7


def test_attack_checks_inside_docker(vuln_app, safe_app, vuln_checks):
    box = DockerSandbox(image=sandbox_image())
    vulnerable = box.run_checks(vuln_app, vuln_checks)
    safe = box.run_checks(safe_app, vuln_checks)
    assert vulnerable.ok and safe.ok
    assert vulnerable.exploits and all(o.passed for o in vulnerable.exploits.values())
    assert not any(o.passed for o in safe.exploits.values())
    assert all(o.passed for o in safe.functional.values())


def test_runaway_code_is_stopped(tmp_path):
    app = tmp_path / "app"
    checks = tmp_path / "checks"
    app.mkdir()
    checks.mkdir()
    (app / "app.py").write_text("x = 1\n")
    (checks / "check_hang.py").write_text("import time\n\n\ndef test_hang():\n    time.sleep(600)\n")
    box = DockerSandbox(image=sandbox_image(), timeout=8)
    run = box.run_checks(app, checks)
    assert not run.ok and "timed out" in run.error
    leftovers = subprocess.run(
        ["docker", "ps", "-q", "--filter", "name=scai-check-"], capture_output=True, text=True, check=False
    )
    assert leftovers.stdout.strip() == ""
