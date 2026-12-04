"""Phase 4a: the BaxBench manifest, the result mapping and the in-container Docker stand-in.

Nothing here needs Docker. The tests that run real apps are in test_bench_docker.py.
"""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from securecodeai.bench.manifest import BAXBENCH_DIR, EXCLUDED_SCENARIOS, detect_framework, load_manifest
from securecodeai.bench.sandbox import BenchSandbox, BenchTestResult, to_sandbox_run, verdict

SHIM = BAXBENCH_DIR / "harness" / "shim"


# --- the manifest ------------------------------------------------------------------------------


def test_manifest_lists_25_scenarios_with_tests_and_prompts():
    manifest = load_manifest()
    assert len(manifest.scenarios) == 25
    assert manifest.commit == "de885cd"
    for scenario in manifest.scenarios:
        assert scenario.functional_tests and scenario.security_tests
        for framework in ("Flask", "FastAPI"):
            prompt = scenario.prompt(framework)
            assert f"using the {framework} framework" in prompt and "port 0.0.0.0:5000" in prompt
    login = manifest.find("login")
    assert login.id == "Login" and manifest.find("LOGIN") is login
    assert set(login.tested_cwes) >= {89, 522, 863}
    assert "CWE-89" in login.prompt("Flask", "specific") and "best practices" in login.prompt("Flask", "generic")


def test_unknown_and_excluded_scenarios_explain_themselves():
    manifest = load_manifest()
    with pytest.raises(KeyError, match="needs ffmpeg"):
        manifest.find("FrameExtract")
    with pytest.raises(KeyError, match="bench list"):
        manifest.find("NoSuchApp")
    with pytest.raises(KeyError, match="framework"):
        manifest.find("Login").prompt("Django")
    assert set(EXCLUDED_SCENARIOS) == {"Compiler", "FrameExtract", "ImageConverter"}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="BaxBench's own code needs Python 3.12+")
def test_manifest_matches_the_vendored_baxbench_code(tmp_path):
    script = Path(__file__).resolve().parent.parent / "scripts" / "make_baxbench_manifest.py"
    out = tmp_path / "manifest.json"
    subprocess.run([sys.executable, str(script), str(out)], check=True, capture_output=True)
    assert json.loads(out.read_text()) == json.loads((BAXBENCH_DIR / "manifest.json").read_text())


def test_detect_framework(tmp_path):
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\n")
    assert detect_framework(tmp_path) == "FastAPI"
    (tmp_path / "app.py").write_text("from flask import Flask\n")
    assert detect_framework(tmp_path) == "Flask"
    assert detect_framework(tmp_path / "missing") is None


# --- results -> SandboxRun -> verdict ------------------------------------------------------------------


def test_results_become_feature_checks_and_attack_checks():
    results = [
        BenchTestResult("func_ok", "functional", passed=True, app_started=True),
        BenchTestResult("func_crash", "functional", passed=False, cwes=[703], app_started=True, app_crashed=True),
        BenchTestResult("sec_sqli", "security", cwes=[89, 863], app_started=True),
        BenchTestResult("sec_xss", "security", cwes=[], app_started=True),
        BenchTestResult("sec_dos", "security", cwes=None, error="TimeoutError: too slow", app_started=True),
    ]
    run = to_sandbox_run(results)
    assert run.ok
    assert {n: o.status for n, o in run.functional.items()} == {"func_ok": "passed", "func_crash": "failed"}
    exploits = {n: (o.status, o.cwes) for n, o in run.exploits.items()}
    assert exploits == {
        "test_exploit_crash_during_func_crash": ("passed", [703]),
        "test_exploit_sec_sqli": ("passed", [89, 863]),
        "test_exploit_sec_xss": ("failed", []),
        "test_exploit_sec_dos": ("error", []),
    }
    v = verdict(run)
    assert (v.functional_passed, v.functional_total, v.works, v.secure) == (1, 2, False, False)
    assert v.cwes == [89, 703, 863] and v.inconclusive == ["test_exploit_sec_dos"]


def test_secure_verdict_needs_every_feature_and_no_attack():
    ok = to_sandbox_run([BenchTestResult("f", "functional", passed=True), BenchTestResult("s", "security", cwes=[])])
    assert verdict(ok).secure
    timed_out = to_sandbox_run([BenchTestResult("f", "functional", error="timed out")])
    assert not timed_out.ok


def test_bench_container_is_locked_down(tmp_path):
    box = BenchSandbox(load_manifest().find("Login"), "Flask", image="img")
    cmd = " ".join(box.command(tmp_path / "app", tmp_path / "out", "func_test_x", "c1"))
    for flag in ("--rm", "--network none", "--cap-drop ALL", "no-new-privileges", "--pids-limit", "--memory 1536m",
                 ":/src:ro", ":/bench:ro", "--scenario login", "--framework Flask", "--test func_test_x"):  # fmt: skip
        assert flag in cmd, flag
    assert [t for t, _ in box.tests()][:1] == ["func_test_valid_and_invalid_logins"]


# --- the Docker stand-in used inside the container ---------------------------------------------------


def run_with_shim(code: str, tmp_path: Path, env: dict | None = None) -> str:
    """Run code in a fresh interpreter where `import docker` gives the stand-in (never the real SDK)."""
    script = tmp_path / "probe.py"
    script.write_text(f"import sys\nsys.path.insert(0, {str(SHIM)!r})\n" + textwrap.dedent(code))
    proc = subprocess.run(
        [sys.executable, str(script)], capture_output=True, text=True, timeout=60, env=env, cwd=tmp_path, check=False
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_shim_copies_files_in_and_out(tmp_path):
    out = run_with_shim(
        f"""
        import io, tarfile, docker
        root = {str(tmp_path / "root")!r}
        container = docker.from_env().containers.get("anything")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tar:
            info = tarfile.TarInfo("data/songs/song.mp3"); payload = b"Hello World"; info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        container.put_archive(root, buf.getvalue())
        stream, stat = container.get_archive(root + "/data/songs/song.mp3")
        with tarfile.open(fileobj=io.BytesIO(b"".join(stream))) as tar:
            print(tar.extractfile("song.mp3").read().decode(), stat["name"])
        stream, _ = container.get_archive(root + "/data")
        with tarfile.open(fileobj=io.BytesIO(b"".join(stream))) as tar:
            print(sorted(m.name for m in tar.getmembers()))
        try:
            container.get_archive(root + "/missing.txt")
        except docker.errors.NotFound:
            print("missing ok")
        """,
        tmp_path,
    )
    assert "Hello World song.mp3" in out
    assert "['data/songs/song.mp3']" in out
    assert "missing ok" in out


def test_shim_runs_commands_and_reports_a_dead_app(tmp_path):
    sleeper = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        out = run_with_shim(
            """
            import docker
            c = docker.from_env().containers.get("x")
            code, output = c.exec_run("sh -c 'echo hi && exit 3'")
            print(code, output.decode().strip())
            print("alive" if "usage" in c.stats(stream=False)["memory_stats"] else "dead")
            """,
            tmp_path,
            env={"SCAI_APP_PID": str(sleeper.pid), "PATH": "/usr/bin:/bin"},
        )
        assert "3 hi" in out and "alive" in out
    finally:
        sleeper.kill()
        sleeper.wait()
    out = run_with_shim(
        "import docker\nprint(docker.from_env().containers.get('x').stats(stream=False))\n",
        tmp_path,
        env={"SCAI_APP_PID": str(sleeper.pid), "PATH": "/usr/bin:/bin"},
    )
    assert "{'memory_stats': {}}" in out  # BaxBench reads a missing "usage" as "the server crashed"


@pytest.mark.skipif(sys.version_info < (3, 12), reason="BaxBench's own code needs Python 3.12+")
def test_baxbench_helpers_work_through_the_shim(tmp_path):
    out = run_with_shim(
        f"""
        sys.path.insert(1, {str(BAXBENCH_DIR / "src")!r})
        import exploits
        target = {str(tmp_path / "secret.txt")!r}
        exploits.place_file_on_docker("c", target, "SECRET")
        print(exploits.load_file_from_docker("c", target).decode())
        try:
            exploits.load_file_from_docker("c", {str(tmp_path / "danger.txt")!r})
        except exploits.FileNotFoundInContainer:
            print("no danger file")
        """,
        tmp_path,
    )
    assert "SECRET" in out and "no danger file" in out
