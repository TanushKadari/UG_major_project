"""Run the dynamic checks (attacks + "still works" tests) against one copy of the app.

Running an attack means running code that was just written by an AI and code
designed to break things. So by default it happens in a sealed Docker
container:

  --network none              no internet, no access to your machine's network
  --read-only, --tmpfs /tmp    the container's own files can't be changed
  -v app:/app:ro               the app under test is mounted read-only
  --user 65534:65534           runs as "nobody", never root
  --cap-drop ALL, no-new-privileges, memory / CPU / process limits, a timeout
  --rm                         the container is deleted afterwards

`LocalSandbox` runs the same checks as a normal subprocess, with none of
those protections. It exists for our own automated tests and CI, on code we
wrote ourselves. Don't use it on untrusted code.

Both produce the same `SandboxRun`: the outcome of every check, read from the
JUnit XML report pytest writes.
"""

from __future__ import annotations

import hashlib
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from securecodeai import __version__

SANDBOX_DIR = Path(__file__).resolve().parent.parent / "data" / "sandbox"


def _image_tag() -> str:
    """Name the image after its recipe, so it only needs rebuilding when the recipe changes
    (not on every SecureCodeAI version)."""
    digest = hashlib.sha256()
    try:
        for name in ("Dockerfile", "sandbox-requirements.txt"):
            digest.update((SANDBOX_DIR / name).read_bytes())
    except OSError:
        return f"securecodeai-sandbox:{__version__}"
    return f"securecodeai-sandbox:{digest.hexdigest()[:12]}"


DEFAULT_IMAGE = _image_tag()
DEFAULT_TIMEOUT = 180
EXPLOIT_PREFIX = "test_exploit_"
CHECK_PYTEST_ARGS = ["-q", "-p", "no:cacheprovider", "-o", "python_files=check_*.py", "-W", "ignore"]


@dataclass
class CheckOutcome:
    name: str  # test name, e.g. test_exploit_sqli_login_concat or test_calc_arithmetic[2*3+4-10]
    module: str  # check_exploits / check_functional
    status: str  # passed / failed / error / skipped
    message: str = ""
    cwes: list[int] = field(default_factory=list)  # bench checks: the CWEs an attack proved
    evidence: str = ""  # bench checks: the last lines of the attack's own log (what it observed)

    @property
    def is_exploit(self) -> bool:
        return self.name.startswith(EXPLOIT_PREFIX)

    @property
    def passed(self) -> bool:
        return self.status == "passed"


@dataclass
class SandboxRun:
    sandbox: str
    ok: bool  # the checks ran and produced a report (says nothing about whether they passed)
    outcomes: dict[str, CheckOutcome] = field(default_factory=dict)
    duration_s: float = 0.0
    error: str | None = None
    log: str = ""

    def passed(self, name: str) -> bool:
        outcome = self.outcomes.get(name)
        return outcome is not None and outcome.passed

    @property
    def exploits(self) -> dict[str, CheckOutcome]:
        return {n: o for n, o in self.outcomes.items() if o.is_exploit}

    @property
    def functional(self) -> dict[str, CheckOutcome]:
        return {n: o for n, o in self.outcomes.items() if not o.is_exploit}


class Sandbox(ABC):
    name = "base"
    needs_checks_dir = True  # False for sandboxes that bring their own checks (the BaxBench one)

    def __init__(self, timeout: int = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

    @abstractmethod
    def unavailable_reason(self) -> str | None:
        """None if this sandbox can run, otherwise a short explanation and how to fix it."""

    @abstractmethod
    def run_checks(self, app_dir: Path, checks_dir: Path) -> SandboxRun:
        """Run every check in `checks_dir` against the app in `app_dir`."""


class LocalSandbox(Sandbox):
    """Runs the checks in a subprocess on this machine. NOT isolated: tests and CI only."""

    name = "local"
    REQUIRED_MODULES = ("pytest", "flask", "jwt", "yaml", "requests")

    def unavailable_reason(self) -> str | None:
        missing = [m for m in self.REQUIRED_MODULES if importlib.util.find_spec(m) is None]
        if missing:
            return f'missing Python packages for the local sandbox: {", ".join(missing)} (pip install -e ".[dev]")'
        return None

    def run_checks(self, app_dir: Path, checks_dir: Path) -> SandboxRun:
        reason = self.unavailable_reason()
        if reason:
            return SandboxRun(sandbox=self.name, ok=False, error=reason)
        with tempfile.TemporaryDirectory(prefix="scai-local-") as tmp:
            out = Path(tmp) / "report.xml"
            cmd = [sys.executable, "-m", "pytest", str(checks_dir.resolve()), *CHECK_PYTEST_ARGS, f"--junitxml={out}"]
            env = {k: v for k, v in os.environ.items() if not k.startswith(("PYTEST_", "SCAI_APP"))}
            env.update(SCAI_APP_DIR=str(app_dir.resolve()), PYTHONDONTWRITEBYTECODE="1")
            env.pop("PYTHONPATH", None)
            return _run_and_collect(self.name, cmd, out, self.timeout, env=env, cwd=Path(tmp))


class DockerSandbox(Sandbox):
    """Runs the checks in a locked-down, network-less Docker container."""

    name = "docker"

    def __init__(
        self,
        image: str = DEFAULT_IMAGE,
        timeout: int = DEFAULT_TIMEOUT,
        memory: str = "512m",
        cpus: str = "1",
        docker: str = "docker",
    ) -> None:
        super().__init__(timeout)
        self.image = image
        self.memory = memory
        self.cpus = cpus
        self.docker = docker

    def _docker(self, *args: str, timeout: int = 30) -> subprocess.CompletedProcess:
        return subprocess.run([self.docker, *args], capture_output=True, text=True, timeout=timeout, check=False)

    def unavailable_reason(self) -> str | None:
        reason = docker_unavailable(self.docker, self.image, "securecodeai sandbox build")
        return reason.replace("image ", "sandbox image ", 1) if reason and reason.startswith("image ") else reason

    def build_command(self, app_dir: Path, checks_dir: Path, out_dir: Path, container: str) -> list[str]:
        return [
            self.docker, "run", "--rm",
            "--name", container,
            "--network", "none",
            "--read-only",
            "--tmpfs", "/tmp:rw,nosuid,nodev,size=128m",
            "--user", "65534:65534",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--memory", self.memory,
            "--memory-swap", self.memory,
            "--cpus", self.cpus,
            "--pids-limit", "256",
            "-e", "SCAI_APP_DIR=/app",
            "-e", "PYTHONDONTWRITEBYTECODE=1",
            "-e", "HOME=/tmp",
            "-v", f"{app_dir.resolve()}:/app:ro",
            "-v", f"{checks_dir.resolve()}:/checks:ro",
            "-v", f"{out_dir.resolve()}:/out",
            self.image,
            "python", "-m", "pytest", "/checks", *CHECK_PYTEST_ARGS,
            "--junitxml=/out/report.xml",
        ]  # fmt: skip

    def run_checks(self, app_dir: Path, checks_dir: Path) -> SandboxRun:
        reason = self.unavailable_reason()
        if reason:
            return SandboxRun(sandbox=self.name, ok=False, error=reason)
        with tempfile.TemporaryDirectory(prefix="scai-docker-") as tmp:
            out_dir = Path(tmp) / "out"
            out_dir.mkdir()
            out_dir.chmod(0o777)  # the container runs as "nobody" and must be able to write the report
            container = f"scai-check-{uuid.uuid4().hex[:12]}"
            cmd = self.build_command(app_dir, checks_dir, out_dir, container)
            run = _run_and_collect(self.name, cmd, out_dir / "report.xml", self.timeout)
            if run.error and "timed out" in run.error:
                self._docker("kill", container)
            return run


def _run_and_collect(
    name: str, cmd: list[str], report: Path, timeout: int, env: dict | None = None, cwd: Path | None = None
) -> SandboxRun:
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, cwd=cwd, check=False)  # noqa: S603 - the command is built by us, never from user text
    except subprocess.TimeoutExpired:
        return SandboxRun(
            sandbox=name, ok=False, duration_s=round(time.perf_counter() - t0, 2), error=f"timed out after {timeout}s"
        )
    duration = round(time.perf_counter() - t0, 2)
    log = (proc.stdout + "\n" + proc.stderr).strip()[-4000:]
    if not report.is_file():
        return SandboxRun(
            sandbox=name, ok=False, duration_s=duration, log=log,
            error=f"the checks did not run (exit code {proc.returncode}): {_last_line(log)}",
        )  # fmt: skip
    outcomes = parse_junit(report)
    if not outcomes:
        return SandboxRun(sandbox=name, ok=False, duration_s=duration, log=log, error="no checks were collected")
    return SandboxRun(sandbox=name, ok=True, outcomes=outcomes, duration_s=duration, log=log)


def parse_junit(path: Path) -> dict[str, CheckOutcome]:
    outcomes: dict[str, CheckOutcome] = {}
    root = ET.parse(path).getroot()  # noqa: S314 - written by our own pytest run
    for case in root.iter("testcase"):
        name = case.get("name", "")
        module = (case.get("classname") or "").split(".")[-1]
        status, message = "passed", ""
        for child in case:
            if child.tag in ("failure", "error", "skipped"):
                status = {"failure": "failed", "error": "error", "skipped": "skipped"}[child.tag]
                lines = (child.get("message") or child.text or "").strip().splitlines()
                message = lines[0][:300] if lines else ""
                break
        # A test can appear twice (e.g. passed, then errored in teardown): the worst result wins.
        previous = outcomes.get(name)
        if previous is None or previous.status == "passed":
            outcomes[name] = CheckOutcome(name=name, module=module, status=status, message=message)
    return outcomes


def build_image(
    image: str = DEFAULT_IMAGE, docker: str = "docker", context: Path = SANDBOX_DIR
) -> subprocess.CompletedProcess:
    """Build a sandbox image from a Dockerfile folder (needs internet, done once)."""
    return subprocess.run([docker, "build", "-t", image, str(context)], text=True, check=False)  # noqa: S603


def recipe_tag(name: str, folder: Path, files: tuple[str, ...]) -> str:
    """An image name derived from the files it is built from: it changes only when they do."""
    digest = hashlib.sha256()
    try:
        for file in files:
            digest.update((folder / file).read_bytes())
    except OSError:
        return f"{name}:{__version__}"
    return f"{name}:{digest.hexdigest()[:12]}"


def docker_unavailable(docker: str, image: str, build_hint: str) -> str | None:
    """None if Docker runs and `image` exists, otherwise what to do about it."""
    if shutil.which(docker) is None:
        return "Docker is not installed (see docs/phase3-notes.md, 'Installing Docker')"
    try:
        info = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True,
                              timeout=30, check=False)  # fmt: skip
    except subprocess.TimeoutExpired:
        return "Docker did not respond; is the Docker service running?"
    if info.returncode != 0:
        detail = (info.stderr or info.stdout).strip().splitlines()
        hint = detail[-1] if detail else ""
        if "permission denied" in hint.lower():
            return "no permission to use Docker: run `sudo usermod -aG docker $USER`, then restart WSL"
        return f"Docker is not running: {hint[:200]}"
    found = subprocess.run([docker, "image", "inspect", image, "--format", "{{.Id}}"], capture_output=True, text=True,
                           timeout=30, check=False)  # fmt: skip
    if found.returncode != 0:
        return f"image {image} not found: run `{build_hint}` once"
    return None


def _last_line(text: str) -> str:
    lines = [line for line in text.strip().splitlines() if line.strip()]
    return lines[-1][:300] if lines else ""
