"""Core data model shared by every SecureCodeAI component.

Every scanner (Bandit, Semgrep, pip-audit, the package checker and, in Phase 2,
the LLM reviewer) converts its own output into `Finding` objects. Everything
downstream (grouping, scoring, fix generation, verification) only ever sees
`Finding`s, so this file is the contract between modules. Change it carefully
and tell the whole team when you do.
"""

from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Higher number = more severe. Use this for sorting and comparisons."""
        return _SEVERITY_RANK[self]

    @classmethod
    def parse(cls, value: str | None, default: Severity | None = None) -> Severity:
        """Map the many severity vocabularies tools use onto ours.

        Bandit says HIGH/MEDIUM/LOW, Semgrep says ERROR/WARNING/INFO (or
        CRITICAL/HIGH/... in newer rules). Unknown values fall back to `default`.
        """
        if value is None:
            return default or cls.MEDIUM
        key = str(value).strip().lower()
        if key in _ALIASES:
            return _ALIASES[key]
        return default or cls.MEDIUM


_SEVERITY_RANK = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}

_ALIASES = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "error": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "warning": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "inventory": Severity.INFO,
    "experiment": Severity.INFO,
    "undefined": Severity.LOW,
}


class FindingKind(str, Enum):
    CODE = "code"  # a weakness in the source code itself
    DEPENDENCY = "dependency"  # a problem with a third-party package


class Location(BaseModel):
    file: str = Field(description="Path relative to the scan root, POSIX style")
    start_line: int | None = None
    end_line: int | None = None

    def __str__(self) -> str:
        return f"{self.file}:{self.start_line}" if self.start_line else self.file


class DependencyInfo(BaseModel):
    package: str
    version: str | None = None
    fixed_version: str | None = Field(
        default=None, description="Lowest version that fixes every known advisory, if known"
    )
    advisory_ids: list[str] = Field(default_factory=list, description="PYSEC/GHSA/CVE ids")


class Finding(BaseModel):
    """One issue reported by one tool at one place."""

    tool: str = Field(description="Which detector produced this: bandit, semgrep, pip-audit, ...")
    rule_id: str = Field(description="The tool's own rule/test id, e.g. B608 or scai-sqli")
    kind: FindingKind = FindingKind.CODE
    title: str
    message: str
    severity: Severity
    tool_severity: str | None = Field(default=None, description="Raw severity from the tool")
    tool_confidence: str | None = Field(
        default=None,
        description="Raw confidence label from the tool. NOT a probability; "
        "calibrated confidence is computed in Phase 2.",
    )
    cwe: str | None = Field(default=None, description='Normalised CWE id, e.g. "CWE-89"')
    location: Location
    snippet: str | None = None
    dependency: DependencyInfo | None = None
    references: list[str] = Field(default_factory=list)
    fix: str | None = Field(default=None, description="Suggested fix, when the detector provides one")
    evidence: str | None = Field(
        default=None, description="What a dynamic check observed when it proved this (e.g. the end of an attack's log)"
    )

    @computed_field  # type: ignore[prop-decorator]
    @property
    def cwe_name(self) -> str | None:
        from securecodeai.cwe import cwe_name

        return cwe_name(self.cwe)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        """Stable id for this finding within one scan.

        Note: it includes the line number, so it changes if code above it moves.
        Phase 3 (fix verification) will match findings before/after a patch with
        a location-tolerant comparison instead of relying on this alone.
        """
        package = self.dependency.package if self.dependency else ""
        raw = "|".join([self.tool, self.rule_id, self.location.file, str(self.location.start_line), package])
        return hashlib.sha1(raw.encode()).hexdigest()[:12]


class ToolStatus(str, Enum):
    OK = "ok"
    FAILED = "failed"
    SKIPPED = "skipped"


class ToolRun(BaseModel):
    """What happened when we ran one scanner."""

    name: str
    status: ToolStatus
    version: str | None = None
    duration_s: float = 0.0
    findings: int = 0
    message: str | None = None


class EvidenceLevel(str, Enum):
    """How much independent evidence supports an issue (see correlation.py).

    Deliberately a label, not a probability: a calibrated probability needs
    labelled data, which the Phase 4 benchmark provides (exploit results).
    """

    CONFIRMED = "confirmed"  # a factual lookup (CVE database, PyPI) or, from Phase 3, a working exploit
    STRONG = "strong"  # two or more independent sources agree
    MODERATE = "moderate"  # one rule-based tool, not contradicted
    WEAK = "weak"  # only the LLM says so; needs verification
    DISPUTED = "disputed"  # a tool flagged it but the LLM triage judged it a false positive

    @property
    def rank(self) -> int:
        order = ["disputed", "weak", "moderate", "strong", "confirmed"]
        return order.index(self.value)


class FindingGroup(BaseModel):
    """Findings from different tools that point at the same underlying issue.

    `grouping.py` decides which findings belong together; `correlation.py`
    then attaches the evidence level and the signals behind it.
    """

    group_id: str
    title: str
    kind: FindingKind
    cwe: str | None
    family: str
    severity: Severity
    location: Location
    tools: list[str]
    fingerprints: list[str]
    evidence: EvidenceLevel | None = None
    signals: dict[str, Any] = Field(
        default_factory=dict,
        description="Raw evidence features (tool agreement, LLM verdicts). Phase 5 learns from these.",
    )
    llm_verdict: str | None = Field(default=None, description="true_positive / false_positive / uncertain")
    llm_verdict_confidence: float | None = None
    llm_reason: str | None = None


class LLMUsage(BaseModel):
    """What the LLM layer did during one scan: for cost tracking and reproducibility."""

    provider: str
    model: str
    model_version: str | None = Field(default=None, description="Exact version the API reported")
    requests: int = 0
    cache_hits: int = 0
    prompt_tokens: int = 0
    output_tokens: int = 0
    failures: int = 0
    dropped_findings: int = Field(
        default=0, description="LLM findings discarded because they pointed at files/lines that don't exist"
    )
    models: dict[str, int] = Field(
        default_factory=dict, description="With SCAI_LLM_MODEL=auto: requests answered by each model"
    )


class ScanResult(BaseModel):
    target: str
    started_at: datetime
    duration_s: float
    tools: list[ToolRun]
    findings: list[Finding]
    groups: list[FindingGroup] = Field(default_factory=list)
    llm: LLMUsage | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def issue_counts(self) -> dict[str, int]:
        """Number of distinct issues (groups) per severity."""
        counts = {s.value: 0 for s in Severity}
        for group in self.groups:
            counts[group.severity.value] += 1
        return counts

    def groups_at_or_above(self, severity: Severity) -> list[FindingGroup]:
        return [g for g in self.groups if g.severity.rank >= severity.rank]

    def findings_for(self, group: FindingGroup) -> list[Finding]:
        wanted = set(group.fingerprints)
        return [f for f in self.findings if f.fingerprint in wanted]
