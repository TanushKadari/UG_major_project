"""Run a set of scanners on a target and assemble one ScanResult.

This is the function the CLI, the future API and the benchmark harness all call.

Pipeline:
  1. run the selected scanners in parallel (optionally including the LLM reviewer)
  2. group findings that describe the same issue            (grouping.py)
  3. optionally ask the LLM to triage each scanner issue    (triage.py)
  4. attach an evidence level and signals to every issue    (correlation.py)
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.correlation import correlate
from securecodeai.grouping import group_findings
from securecodeai.llm.client import LLMClient
from securecodeai.models import Finding, ScanResult, ToolRun, ToolStatus
from securecodeai.scanners import SCANNERS, BanditScanner, LLMReviewer, Scanner, SemgrepScanner
from securecodeai.triage import TRIAGE_TOOL, triage_groups

DEFAULT_TOOLS: tuple[str, ...] = ("bandit", "semgrep", "deps", "packages")


@dataclass
class LLMOptions:
    """How to use the LLM in a scan. `client` is None when it isn't configured."""

    client: LLMClient | None
    unavailable: str | None = None  # why client is None, shown to the user
    detect: bool = True  # run the LLM reviewer as a fifth inspector
    triage: bool = True  # ask the LLM to judge the scanners' findings
    max_chars: int = 100_000


def build_scanners(
    tools: list[str] | tuple[str, ...],
    semgrep_configs: list[str] | None = None,
    llm: LLMOptions | None = None,
    strict: bool = False,
) -> list[Scanner]:
    unknown = [t for t in tools if t not in SCANNERS]
    if unknown:
        raise ValueError(f"unknown tool(s): {', '.join(unknown)}. Choose from: {', '.join(SCANNERS)}")
    scanners: list[Scanner] = []
    for name in tools:
        if name == "semgrep":
            scanners.append(SemgrepScanner(extra_configs=semgrep_configs, ignore_suppressions=strict))
        elif name == "bandit":
            scanners.append(BanditScanner(ignore_suppressions=strict))
        elif name == "llm":
            if llm is None:
                scanners.append(LLMReviewer())
            else:
                scanners.append(LLMReviewer(client=llm.client, unavailable=llm.unavailable, max_chars=llm.max_chars))
        else:
            scanners.append(SCANNERS[name]())
    return scanners


def scan(
    target: Path,
    tools: list[str] | tuple[str, ...] = DEFAULT_TOOLS,
    offline: bool = False,
    semgrep_configs: list[str] | None = None,
    llm: LLMOptions | None = None,
    strict: bool = False,
) -> ScanResult:
    """Scan `target`. `strict=True` makes the scanners ignore "# nosec" / "# nosemgrep"
    comments; the fix verifier uses it so a fix can't pass by hiding an issue."""
    target = target.resolve()
    if not target.exists():
        raise FileNotFoundError(target)

    tools = list(tools)
    if llm is not None and llm.detect and "llm" not in tools:
        tools.append("llm")
    scanners = build_scanners(tools, semgrep_configs, llm, strict=strict)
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
    groups = group_findings(findings)

    verdicts = {}
    reviewer_quota_hit = any(
        r.name == "llm-review" and r.status == ToolStatus.FAILED and "(429)" in (r.message or "") for r in runs
    )
    if llm is not None and llm.triage:
        if llm.client is None:
            runs.append(ToolRun(name=TRIAGE_TOOL, status=ToolStatus.SKIPPED, message=llm.unavailable))
        elif offline and llm.client.provider != "ollama":
            runs.append(ToolRun(name=TRIAGE_TOOL, status=ToolStatus.SKIPPED, message="offline mode"))
        elif reviewer_quota_hit:
            runs.append(
                ToolRun(name=TRIAGE_TOOL, status=ToolStatus.SKIPPED, message="skipped: AI quota reached during review")
            )
        else:
            outcome = triage_groups(llm.client, target, groups, findings, max_chars=llm.max_chars)
            runs.append(outcome.run)
            verdicts = outcome.verdicts

    groups = correlate(groups, findings, verdicts)
    usage = llm.client.usage.model_copy() if llm is not None and llm.client is not None else None

    return ScanResult(
        target=str(target),
        started_at=started_at,
        duration_s=round(time.perf_counter() - t0, 2),
        tools=runs,
        findings=findings,
        groups=groups,
        llm=usage,
    )
