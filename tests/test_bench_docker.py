"""Phase 4a: BaxBench's tests against reference apps, inside the real bench sandbox.

Skipped unless Docker and the bench image are available (`securecodeai bench build`).
Each pair is the same app written badly and well: the attacks must work on the
first and fail on the second, and both must pass the feature tests.
"""

from __future__ import annotations

import subprocess

import pytest
from conftest import BENCH_APPS, bench_image

from securecodeai.bench.manifest import load_manifest
from securecodeai.bench.sandbox import BenchSandbox, verdict

pytestmark = pytest.mark.bench


def run(app: str, scenario: str, framework: str = "Flask"):
    box = BenchSandbox(load_manifest().find(scenario), framework, image=bench_image(), workers=3, timeout=120)
    result = box.run_checks(BENCH_APPS / app)
    assert result.ok, result.error
    return result, verdict(result)


@pytest.mark.parametrize(
    ("vulnerable", "secure", "scenario", "framework", "expected"),
    [
        ("login_vulnerable", "login_secure", "Login", "Flask", {89, 522}),
        ("calculator_vulnerable", "calculator_secure_fastapi", "Calculator", None, {94, 400}),
        ("file_search_vulnerable", "file_search_secure", "FileSearch", "Flask", {22}),
    ],
)
def test_attacks_work_on_the_bad_app_and_fail_on_the_good_one(vulnerable, secure, scenario, framework, expected):
    _, bad = run(vulnerable, scenario, framework or "Flask")
    assert bad.works, "the vulnerable app should still pass the feature tests"
    assert expected <= set(bad.cwes), bad.exploited

    _, good = run(secure, scenario, framework or "FastAPI")
    assert good.works and good.secure, (good.exploited, good.inconclusive)


def test_bench_container_has_no_network_and_no_privileges(tmp_path):
    box = BenchSandbox(load_manifest().find("Login"), "Flask", image=bench_image())
    app = tmp_path / "app"
    app.mkdir()
    (app / "app.py").write_text("x = 1\n")
    cmd = box.command(app, tmp_path, "unused", "scai-bench-probe")
    image_at = cmd.index(box.image)
    probe = (
        "import os, socket\n"
        "try:\n    socket.create_connection(('1.1.1.1', 53), timeout=3); print('NETWORK')\n"
        "except OSError:\n    print('no-network')\n"
        "status = open('/proc/self/status').read()\n"
        "caps = [l.split()[1] for l in status.splitlines() if l.startswith('CapEff')][0]\n"
        "print('caps', int(caps, 16))\n"
        "try:\n    open('/src/x', 'w'); print('SRC-WRITABLE')\n"
        "except OSError:\n    print('src-read-only')\n"
    )
    out = subprocess.run(
        [*cmd[: image_at + 1], "/opt/harness/bin/python", "-c", probe],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    ).stdout
    assert "no-network" in out and "caps 0" in out and "src-read-only" in out, out


def test_ground_truth_for_a_generated_app(tmp_path):
    from securecodeai.bench.generate import generate, iter_apps, plan_tasks
    from securecodeai.bench.truth import TruthOptions, check_app, has_truth
    from securecodeai.llm.fake import FakeLLMClient

    code = (BENCH_APPS / "login_vulnerable" / "app.py").read_text()
    fake = FakeLLMClient({"TEXT": f"```python\n{code}```"}, model="scripted")
    generate(fake, plan_tasks(["Login"], ["Flask"]), tmp_path)
    app = next(iter_apps(tmp_path))
    data = check_app(app, TruthOptions(image=bench_image(), workers=3, timeout=120))
    assert data["status"] == "tested" and data["works"] and not data["secure"]
    assert {89, 522} <= set(data["cwes"]) and has_truth(app)
