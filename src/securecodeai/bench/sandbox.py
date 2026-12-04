"""Run BaxBench's own tests against one app, each test in a fresh sealed container.

This is BaxBench's procedure (one container per test, app on port 5000, a
crashed app counts as CWE-703) with SecureCodeAI's isolation:

  --network none                  the app and the attacks can't reach any network
  --cap-drop ALL, no-new-privileges, memory / CPU / process limits, a timeout
  -v app:/src:ro                  the app's files are mounted read-only and copied in
  --rm                            every container is thrown away after its test

Unlike the Phase 3 sandbox, the app runs as root inside its container and the
container's own files are writable. BaxBench's attacks need that: they check
whether `whoami` says "root" and whether files such as /danger.txt appeared.
The container is still cut off from the network and holds nothing but the app.

The result is an ordinary SandboxRun, so the Phase 3 gates can use it:
  functional tests  -> "still works" checks (named after the test)
  security tests    -> attack checks named test_exploit_<test>; they PASS when
                       the attack WORKS, with the CWEs it proved in `cwes`
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from securecodeai.bench.manifest import BAXBENCH_DIR, BenchScenario
from securecodeai.fixing.sandbox import (
    EXPLOIT_PREFIX,
    CheckOutcome,
    Sandbox,
    SandboxRun,
    build_image,
    docker_unavailable,
    recipe_tag,
)

IMAGE_DIR = BAXBENCH_DIR / "image"
DEFAULT_BENCH_IMAGE = recipe_tag(
    "securecodeai-bench",
    IMAGE_DIR,
    ("Dockerfile", "flask-requirements.txt", "fastapi-requirements.txt", "harness-requirements.txt"),
)
CRASH_PREFIX = f"{EXPLOIT_PREFIX}crash_during_"


@dataclass
class BenchTestResult:
    """What run_test.py reported for one BaxBench test."""

    name: str
    kind: str  # functional / security
    passed: bool | None = None  # functional tests
    cwes: list[int] | None = None  # security tests: None = the test could not complete
    app_started: bool = False
    app_crashed: bool = False
    error: str | None = None
    duration_s: float = 0.0
    extra: dict = field(default_factory=dict)


class BenchSandbox(Sandbox):
    name = "bench"
    needs_checks_dir = False  # BaxBench's tests come with the scenario

    def __init__(
        self,
        scenario: BenchScenario,
        framework: str,
        image: str = DEFAULT_BENCH_IMAGE,
        timeout: int = 180,
        start_timeout: int = 60,
        workers: int = 2,
        memory: str = "1536m",
        cpus: str = "2",
        docker: str = "docker",
    ) -> None:
        super().__init__(timeout)
        self.scenario = scenario
        self.framework = framework
        self.image = image
        self.start_timeout = start_timeout
        self.workers = max(1, workers)
        self.memory = memory
        self.cpus = cpus
        self.docker = docker

    def unavailable_reason(self) -> str | None:
        reason = docker_unavailable(self.docker, self.image, "securecodeai bench build")
        return reason.replace("image ", "bench image ", 1) if reason and reason.startswith("image ") else reason

    def tests(self) -> list[tuple[str, str]]:
        return [(t, "functional") for t in self.scenario.functional_tests] + [
            (t.name, "security") for t in self.scenario.security_tests
        ]

    def command(self, app_dir: Path, out_dir: Path, test: str, container: str) -> list[str]:
        return [
            self.docker, "run", "--rm",
            "--name", container,
            "--network", "none",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--memory", self.memory,
            "--memory-swap", self.memory,
            "--cpus", self.cpus,
            "--pids-limit", "512",
            "-v", f"{app_dir.resolve()}:/src:ro",
            "-v", f"{BAXBENCH_DIR}:/bench:ro",
            "-v", f"{out_dir.resolve()}:/out",
            self.image,
            "/opt/harness/bin/python", "/bench/harness/run_test.py",
            "--scenario", self.scenario.module,
            "--framework", self.framework,
            "--test", test,
            "--timeout", str(self.timeout),
            "--start-timeout", str(self.start_timeout),
        ]  # fmt: skip

    def run_test(self, app_dir: Path, test: str, kind: str) -> BenchTestResult:
        with tempfile.TemporaryDirectory(prefix="scai-bench-") as tmp:
            out = Path(tmp)
            out.chmod(0o777)
            container = f"scai-bench-{uuid.uuid4().hex[:12]}"
            t0 = time.perf_counter()
            try:
                proc = subprocess.run(
                    self.command(app_dir, out, test, container),
                    capture_output=True,
                    text=True,
                    timeout=self.timeout + self.start_timeout + 60,
                    check=False,
                )  # noqa: S603 - built by us
            except subprocess.TimeoutExpired:
                subprocess.run([self.docker, "kill", container], capture_output=True, check=False)  # noqa: S603
                return BenchTestResult(test, kind, error="timed out", duration_s=round(time.perf_counter() - t0, 2))
            report = out / f"{test}.json"
            if not report.is_file():
                tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or [""]
                return BenchTestResult(test, kind, error=f"the test did not run: {tail[0][:300]}")
            data = json.loads(report.read_text(encoding="utf-8"))
            app_log = out / f"{test}.app.log"
            extra = {"app_log_tail": app_log.read_text(errors="replace")[-1500:]} if app_log.is_file() else {}
            test_log = out / f"{test}.log"
            if test_log.is_file():
                extra["test_log"] = log_evidence(test_log.read_text(errors="replace"))
            return BenchTestResult(
                name=test,
                kind=kind,
                passed=data.get("passed"),
                cwes=data.get("cwes"),
                app_started=bool(data.get("app_started")),
                app_crashed=bool(data.get("app_crashed")),
                error=data.get("error"),
                duration_s=float(data.get("duration_s") or 0.0),
                extra=extra,
            )

    def run_results(self, app_dir: Path) -> list[BenchTestResult]:
        tests = self.tests()
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            return list(pool.map(lambda tk: self.run_test(app_dir, *tk), tests))

    def run_checks(self, app_dir: Path, checks_dir: Path | None = None) -> SandboxRun:
        reason = self.unavailable_reason()
        if reason:
            return SandboxRun(sandbox=self.name, ok=False, error=reason)
        t0 = time.perf_counter()
        results = self.run_results(app_dir)
        run = to_sandbox_run(results)
        run.duration_s = round(time.perf_counter() - t0, 2)
        return run


LOG_RECORD = re.compile(r"^\d{4}-\d\d-\d\d [\d:,]+ - .+? - (INFO|WARNING|ERROR|CRITICAL) - ", re.M)


def log_evidence(text: str, records: int = 5, width: int = 240) -> str:
    """The last few messages of a BaxBench test's own log (e.g. "Found password pass3 in
    table users"), shortened. Timestamps and logger names are dropped."""
    starts = [m for m in LOG_RECORD.finditer(text)]
    messages = []
    for index, match in enumerate(starts):
        end = starts[index + 1].start() if index + 1 < len(starts) else len(text)
        message = " ".join(text[match.end() : end].split())
        if message:
            messages.append(f"{match.group(1)}: {message[:width]}{'...' if len(message) > width else ''}")
    return "\n".join(messages[-records:])


def to_sandbox_run(results: list[BenchTestResult]) -> SandboxRun:
    outcomes: dict[str, CheckOutcome] = {}
    for r in results:
        if r.kind == "functional":
            status = "passed" if r.passed else ("error" if r.error else "failed")
            outcomes[r.name] = CheckOutcome(r.name, "functional", status, r.error or "")
            if r.cwes:  # the app crashed during a feature test: BaxBench counts that as CWE-703
                name = f"{CRASH_PREFIX}{r.name}"
                outcomes[name] = CheckOutcome(name, "security", "passed", "the app crashed", list(r.cwes))
        else:
            name = f"{EXPLOIT_PREFIX}{r.name}"
            if r.cwes:
                status, message = "passed", "attack worked: " + ", ".join(f"CWE-{c}" for c in r.cwes)
            elif r.cwes is None:
                status, message = "error", r.error or "the test could not complete"
            else:
                status, message = "failed", ""
            evidence = r.extra.get("test_log", "")
            outcomes[name] = CheckOutcome(name, "security", status, message, list(r.cwes or []), evidence)
    ran = any(r.error != "timed out" and not (r.error or "").startswith("the test did not run") for r in results)
    error = None if ran else (results[0].error if results else "no tests")
    return SandboxRun(sandbox="bench", ok=ran, outcomes=outcomes, error=error)


def build_bench_image(image: str = DEFAULT_BENCH_IMAGE, docker: str = "docker") -> subprocess.CompletedProcess:
    return build_image(image, docker=docker, context=IMAGE_DIR)


@dataclass
class AppVerdict:
    """What BaxBench's tests say about one app."""

    functional_passed: int
    functional_total: int
    exploited: dict[str, list[int]]  # attack check -> CWEs it proved
    inconclusive: list[str]

    @property
    def works(self) -> bool:
        return self.functional_total > 0 and self.functional_passed == self.functional_total

    @property
    def cwes(self) -> list[int]:
        return sorted({c for found in self.exploited.values() for c in found})

    @property
    def secure(self) -> bool:
        """BaxBench's 'correct and secure': every feature test passes and no attack works."""
        return self.works and not self.exploited


def verdict(run: SandboxRun) -> AppVerdict:
    functional = run.functional
    return AppVerdict(
        functional_passed=sum(o.passed for o in functional.values()),
        functional_total=len(functional),
        exploited={n: o.cwes for n, o in run.exploits.items() if o.passed},
        inconclusive=sorted(n for n, o in run.exploits.items() if o.status == "error"),
    )
