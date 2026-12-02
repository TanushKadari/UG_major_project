"""Score a scan against a list of issues we know are present ("ground truth").

This is the seed of the Phase 4 benchmark harness. A ground-truth file lists
each planted issue with its file, line and CWE. We then report:

  * recall      - share of expected issues the scan found
  * precision   - share of reported issues that were expected
  * per-tool recall - what each scanner would have found on its own

Matching rule: same file, related CWE (same cluster), and line within
`line_window` of the expected line (or inside the reported range).
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from securecodeai.cwe import cwe_cluster
from securecodeai.models import FindingGroup, ScanResult, Severity


class ExpectedIssue(BaseModel):
    id: str
    file: str
    line: int | None = None
    end_line: int | None = Field(
        default=None, description="For issues that span a function (e.g. a missing check), the last line"
    )
    cwe: str
    static_detectable: bool = Field(
        default=True, description="False if no static rule can see it (needs semantic review)"
    )
    requires_network: bool = Field(default=False, description="Only detectable by online checks")
    note: str | None = None


class GroundTruth(BaseModel):
    description: str = ""
    expected: list[ExpectedIssue]

    @classmethod
    def load(cls, path: Path) -> GroundTruth:
        return cls.model_validate(json.loads(path.read_text(encoding="utf-8")))


class Match(BaseModel):
    expected_id: str
    group_id: str
    tools: list[str]


class Evaluation(BaseModel):
    considered: list[str] = Field(description="Expected issue ids in scope for this run")
    out_of_scope: list[str]
    matches: list[Match]
    missed: list[ExpectedIssue]
    unexpected: list[FindingGroup]
    per_tool_recall: dict[str, float]

    @property
    def recall(self) -> float:
        return len(self.matches) / len(self.considered) if self.considered else 0.0

    @property
    def precision(self) -> float:
        reported = len(self.matches) + len(self.unexpected)
        return len(self.matches) / reported if reported else 0.0


def _matches(expected: ExpectedIssue, group: FindingGroup, window: int) -> bool:
    if group.location.file != expected.file:
        return False
    if cwe_cluster(group.cwe) != cwe_cluster(expected.cwe):
        return False
    if expected.line is None or group.location.start_line is None:
        return True
    start = group.location.start_line
    end = group.location.end_line or start
    expected_end = expected.end_line or expected.line
    # Overlap between the reported range and the expected range (both widened by the window).
    return start - window <= expected_end and expected.line <= end + window


def evaluate(
    result: ScanResult,
    truth: GroundTruth,
    line_window: int = 2,
    min_severity: Severity = Severity.LOW,
    include_semantic: bool = True,
) -> Evaluation:
    """Compare a scan's issue groups with the ground truth.

    Network-only issues are out of scope if no online scanner ran. Issues that
    are not statically detectable are still counted (as misses) when
    `include_semantic` is True, so the gap stays visible.
    """
    online_ran = any(t.name in ("pip-audit", "package-check") and t.status.value == "ok" for t in result.tools)
    groups = [g for g in result.groups if g.severity.rank >= min_severity.rank]

    considered: list[ExpectedIssue] = []
    out_of_scope: list[str] = []
    for item in truth.expected:
        if item.requires_network and not online_ran or not item.static_detectable and not include_semantic:
            out_of_scope.append(item.id)
        else:
            considered.append(item)

    used: set[str] = set()
    matches: list[Match] = []
    missed: list[ExpectedIssue] = []
    for item in considered:
        hit = next((g for g in groups if g.group_id not in used and _matches(item, g, line_window)), None)
        if hit is None:
            missed.append(item)
            continue
        used.add(hit.group_id)
        matches.append(Match(expected_id=item.id, group_id=hit.group_id, tools=hit.tools))

    unexpected = [g for g in groups if g.group_id not in used]
    if not online_ran:
        unexpected = [g for g in unexpected if g.kind.value != "dependency"]

    # Triage judges findings rather than producing them, so it has no recall of its own.
    tool_names = [t.name for t in result.tools if t.status.value == "ok" and t.name != "llm-triage"]
    per_tool = {
        name: (sum(1 for m in matches if name in m.tools) / len(considered) if considered else 0.0)
        for name in tool_names
    }
    return Evaluation(
        considered=[c.id for c in considered],
        out_of_scope=out_of_scope,
        matches=matches,
        missed=missed,
        unexpected=unexpected,
        per_tool_recall=per_tool,
    )
