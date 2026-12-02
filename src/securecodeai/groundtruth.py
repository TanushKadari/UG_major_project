"""Score a scan against a list of issues we know are present ("ground truth").

This is the seed of the Phase 4 benchmark harness. A ground-truth file lists
each planted issue with its file, line and CWE. We then report:

  * recall      - share of expected issues the scan found
  * precision   - share of reported issues that were expected
  * per-tool recall - what each scanner would have found on its own, counted
                  only over the issues that tool is meant to find (code tools
                  are not penalised for dependency issues, and vice versa)
  * after AI triage - the same, if issues the AI disputed are treated as not
                  reported (shows whether triage removes noise or real bugs)

Matching rule: same file, related CWE (same cluster), and line within
`line_window` of the expected line (or inside the reported range).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field

from securecodeai.cwe import cwe_cluster, cwe_family
from securecodeai.models import EvidenceLevel, FindingGroup, ScanResult, Severity

DEPENDENCY_TOOLS = {"pip-audit", "package-check"}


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
    kind: Literal["code", "dependency"] | None = Field(
        default=None, description="Inferred when omitted: supply-chain CWEs and *.txt files are dependency issues"
    )
    note: str | None = None

    @property
    def resolved_kind(self) -> str:
        if self.kind:
            return self.kind
        if cwe_family(self.cwe) == "supply-chain" or self.file.endswith(".txt"):
            return "dependency"
        return "code"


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
    evidence: str | None = None


class Evaluation(BaseModel):
    considered: list[str] = Field(description="Expected issue ids in scope for this run")
    out_of_scope: list[str]
    matches: list[Match]
    missed: list[ExpectedIssue]
    unexpected: list[FindingGroup]
    per_tool_recall: dict[str, float]
    per_tool_scope: dict[str, int] = Field(
        default_factory=dict, description="Number of expected issues each tool is meant to find"
    )

    @property
    def recall(self) -> float:
        return len(self.matches) / len(self.considered) if self.considered else 0.0

    @property
    def precision(self) -> float:
        reported = len(self.matches) + len(self.unexpected)
        return len(self.matches) / reported if reported else 0.0

    @property
    def has_disputed(self) -> bool:
        return any(m.evidence == EvidenceLevel.DISPUTED.value for m in self.matches) or any(
            g.evidence == EvidenceLevel.DISPUTED for g in self.unexpected
        )

    @property
    def recall_after_triage(self) -> float:
        kept = [m for m in self.matches if m.evidence != EvidenceLevel.DISPUTED.value]
        return len(kept) / len(self.considered) if self.considered else 0.0

    @property
    def precision_after_triage(self) -> float:
        kept = [m for m in self.matches if m.evidence != EvidenceLevel.DISPUTED.value]
        noise = [g for g in self.unexpected if g.evidence != EvidenceLevel.DISPUTED]
        reported = len(kept) + len(noise)
        return len(kept) / reported if reported else 0.0


def issue_matches(expected: ExpectedIssue, group: FindingGroup, window: int = 2) -> bool:
    """Does a reported issue group correspond to this expected issue? (rule in the module docstring)"""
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
        hit = next((g for g in groups if g.group_id not in used and issue_matches(item, g, line_window)), None)
        if hit is None:
            missed.append(item)
            continue
        used.add(hit.group_id)
        evidence = hit.evidence.value if hit.evidence else None
        matches.append(Match(expected_id=item.id, group_id=hit.group_id, tools=hit.tools, evidence=evidence))

    unexpected = [g for g in groups if g.group_id not in used]
    if not online_ran:
        unexpected = [g for g in unexpected if g.kind.value != "dependency"]

    # Triage judges findings rather than producing them, so it has no recall of its own.
    tool_names = [t.name for t in result.tools if t.status.value == "ok" and t.name != "llm-triage"]
    kind_of = {c.id: c.resolved_kind for c in considered}
    per_tool: dict[str, float] = {}
    per_scope: dict[str, int] = {}
    for name in tool_names:
        tool_kind = "dependency" if name in DEPENDENCY_TOOLS else "code"
        scope = [c for c in considered if c.resolved_kind == tool_kind]
        hits = sum(1 for m in matches if name in m.tools and kind_of[m.expected_id] == tool_kind)
        per_scope[name] = len(scope)
        per_tool[name] = hits / len(scope) if scope else 0.0
    return Evaluation(
        considered=[c.id for c in considered],
        out_of_scope=out_of_scope,
        matches=matches,
        missed=missed,
        unexpected=unexpected,
        per_tool_recall=per_tool,
        per_tool_scope=per_scope,
    )
