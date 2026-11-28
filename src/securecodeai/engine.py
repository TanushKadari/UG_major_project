"""Run a set of scanners on a target and assemble one ScanResult.

This is the function the CLI, the future API and the benchmark harness all call.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.grouping import group_findings
from securecodeai.models import Finding, ScanResult, ToolRun
from securecodeai.scanners import SCANNERS, Scanner, SemgrepScanner

DEFAULT_TOOLS: tuple[str, ...] = ("bandit", "semgrep", "deps", "packages")


def build_scanners(tools: list[str] | tuple[str, ...], semgrep_configs: list[str] | None = None) -> list[Scanner]:
    unknown = [t for t in tools if t not in SCANNERS]
    if unknown:
        raise ValueError(f"unknown tool(s): {', '.join(unknown)}. Choose from: {', '.join(SCANNERS)}")
    scanners: list[Scanner] = []
    for name in tools:
        if name == "semgrep":
            scanners.append(SemgrepScanner(extra_configs=semgrep_configs))
        else:
            scanners.append(SCANNERS[name]())
    return scanners


def scan(
    target: Path,
    tools: list[str] | tuple[str, ...] = DEFAULT_TOOLS,
    offline: bool = False,
    semgrep_configs: list[str] | None = None,
) -> ScanResult:
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(target)

    scanners = build_scanners(tools, semgrep_configs)
    started_at = datetime.now(timezone.utc)
    t0 = time.perf_counter()

    # Scanners are external processes or network calls, so threads give real
    # parallelism here. Results are collected in the original tool order.
    with ThreadPoolExecutor(max_workers=len(scanners) or 1) as pool:
        futures = [pool.submit(s.run, target, offline) for s in scanners]
        outcomes: list[tuple[ToolRun, list[Finding]]] = [f.result() for f in futures]

    runs = [run for run, _ in outcomes]
    findings = [f for _, found in outcomes for f in found]
    findings.sort(key=lambda f: (-f.severity.rank, f.location.file, f.location.start_line or 0))

    return ScanResult(
        target=str(target),
        started_at=started_at,
        duration_s=round(time.perf_counter() - t0, 2),
        tools=runs,
        findings=findings,
        groups=group_findings(findings),
    )
