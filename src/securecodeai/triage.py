"""LLM triage: ask the model whether each scanner finding is a real vulnerability.

Scanners are over-cautious and produce false positives. Triage gives each
code issue found by a rule-based tool a verdict (true_positive /
false_positive / uncertain), a confidence and a one-line reason.
`correlation.py` turns that into the issue's evidence level.

The model sees the whole files the issues are in, so it can tell whether
input was validated or escaped elsewhere. For big projects we fall back to
a window of lines around each issue.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

from securecodeai.cwe import cwe_name
from securecodeai.llm.client import LLMClient, LLMError
from securecodeai.llm.codebase import SourceFile, render_files
from securecodeai.llm.prompts import TRIAGE_SYSTEM, build_triage_prompt
from securecodeai.llm.schemas import TriageResponse, TriageVerdict
from securecodeai.models import Finding, FindingGroup, FindingKind, ToolRun, ToolStatus
from securecodeai.scanners.llm_reviewer import LLM_TOOL

TRIAGE_TOOL = "llm-triage"
ITEMS_PER_REQUEST = 40
SNIPPET_RADIUS = 15


@dataclass
class TriageOutcome:
    run: ToolRun
    verdicts: dict[str, TriageVerdict] = field(default_factory=dict)  # group_id -> verdict


def _read_source(base: Path, rel: str) -> SourceFile | None:
    try:
        text = (base / rel).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return SourceFile(path=rel, lines=tuple(text.splitlines()))


def _render_window(source: SourceFile, line: int) -> str:
    start = max(1, line - SNIPPET_RADIUS)
    end = min(len(source.lines), line + SNIPPET_RADIUS)
    width = len(str(end))
    safe = [source.lines[n - 1].replace("</file", "<\\/file") for n in range(start, end + 1)]
    body = "\n".join(f"{n:>{width}} | {text}" for n, text in zip(range(start, end + 1), safe, strict=True))
    return f'<file path="{source.path}" lines="{start}-{end}">\n{body}\n</file>'


def triage_candidates(groups: list[FindingGroup]) -> list[FindingGroup]:
    """Code issues found by at least one rule-based tool (dependency facts need no triage)."""
    return [g for g in groups if g.kind == FindingKind.CODE and any(t != LLM_TOOL for t in g.tools)]


def triage_groups(
    client: LLMClient,
    target: Path,
    groups: list[FindingGroup],
    findings: list[Finding],
    max_chars: int = 100_000,
) -> TriageOutcome:
    started = time.perf_counter()
    candidates = triage_candidates(groups)
    if not candidates:
        return TriageOutcome(
            run=ToolRun(name=TRIAGE_TOOL, status=ToolStatus.OK, version=client.label, message="nothing to triage")
        )

    base = target if target.is_dir() else target.parent
    by_fingerprint = {f.fingerprint: f for f in findings}
    sources: dict[str, SourceFile] = {}
    for group in candidates:
        if group.location.file not in sources:
            source = _read_source(base, group.location.file)
            if source is not None:
                sources[group.location.file] = source

    verdicts: dict[str, TriageVerdict] = {}
    missing = 0
    try:
        for start in range(0, len(candidates), ITEMS_PER_REQUEST):
            chunk = candidates[start : start + ITEMS_PER_REQUEST]
            ids = {f"F{start + i + 1}": group for i, group in enumerate(chunk)}
            items = []
            for issue_id, group in ids.items():
                reports = [
                    (f.tool, f.rule_id, f.message[:300])
                    for fp in group.fingerprints
                    if (f := by_fingerprint.get(fp)) is not None and f.tool != LLM_TOOL
                ]
                items.append(
                    {
                        "id": issue_id,
                        "file": group.location.file,
                        "line": group.location.start_line,
                        "cwe": group.cwe,
                        "cwe_name": cwe_name(group.cwe),
                        "reports": reports,
                    }
                )
            needed = [sources[p] for p in sorted({g.location.file for g in chunk}) if p in sources]
            code = render_files(needed)
            if len(code) > max_chars:
                code = "\n\n".join(
                    _render_window(sources[g.location.file], g.location.start_line or 1)
                    for g in chunk
                    if g.location.file in sources
                )
            response = client.complete_json(TRIAGE_SYSTEM, build_triage_prompt(code, items), TriageResponse)
            answered = {v.id: v for v in response.verdicts}
            for issue_id, group in ids.items():
                if issue_id in answered:
                    verdicts[group.group_id] = answered[issue_id]
                else:
                    missing += 1
    except LLMError as exc:
        return TriageOutcome(
            run=ToolRun(
                name=TRIAGE_TOOL,
                status=ToolStatus.FAILED,
                version=client.label,
                duration_s=round(time.perf_counter() - started, 2),
                message=str(exc),
            ),
            verdicts=verdicts,
        )

    return TriageOutcome(
        run=ToolRun(
            name=TRIAGE_TOOL,
            status=ToolStatus.OK,
            version=client.label,
            duration_s=round(time.perf_counter() - started, 2),
            findings=len(verdicts),
            message=f"{missing} issue(s) got no verdict" if missing else None,
        ),
        verdicts=verdicts,
    )
