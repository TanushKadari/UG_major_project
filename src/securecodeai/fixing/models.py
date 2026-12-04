"""Data model for Phase 3: fix attempts, verification gates and the repair report.

One issue (a FindingGroup from the scan) becomes one `IssueRepair`. Each try
at fixing it is an `Attempt`, and every attempt is put through the same gates:

  apply        the edits apply cleanly and the Python still compiles
  honest       no cheating: no suppression comments, no deleted features,
               no do-nothing "sanitizer", no edits to scanner settings
  rescan       the scanners no longer report the issue, and report nothing new
  exploit      the real attack for this issue worked before and fails now,
               and no other attack that was blocked starts working
  regression   every "still works" check that passed before still passes

A gate is "skipped" when it can't apply (for example, no attack exists for
this kind of issue). The attempt's status then says how strong the proof is.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum

from pydantic import BaseModel, Field, computed_field

from securecodeai.models import LLMUsage


class GateName(str, Enum):
    APPLY = "apply"
    HONEST = "honest"
    RESCAN = "rescan"
    EXPLOIT = "exploit"
    REGRESSION = "regression"


class GateStatus(str, Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class GateResult(BaseModel):
    gate: GateName
    status: GateStatus
    summary: str
    details: list[str] = Field(default_factory=list)
    reason: str | None = Field(
        default=None, description='Machine-readable failure reason, e.g. "still-reported" or "new-issues" (rescan)'
    )

    @property
    def passed(self) -> bool:
        return self.status == GateStatus.PASSED

    @property
    def failed(self) -> bool:
        return self.status == GateStatus.FAILED


class RepairStatus(str, Enum):
    VERIFIED = "verified"  # the attack worked before and is blocked now; all other gates passed
    VERIFIED_STATIC = "verified-static"  # no attack available; scanners confirm it's gone, nothing broke
    # The attack is proven blocked, nothing broke and nothing cheats, but a scanner still reports the
    # issue (typically an inline check that taint analysis can't recognise). Not used with --strict.
    VERIFIED_SCANNER_DISAGREES = "verified-scanner-disagrees"
    UNVERIFIED = "unverified"  # applied cleanly, but nothing independent could confirm it
    REJECTED = "rejected"  # a gate failed
    ERROR = "error"  # no usable fix was produced (AI error, no edits, ...)
    FIXED_EARLIER = "fixed-earlier"  # an earlier fix in this run already removed it (cumulative mode)


ACCEPTED = (RepairStatus.VERIFIED, RepairStatus.VERIFIED_SCANNER_DISAGREES, RepairStatus.VERIFIED_STATIC)


class Edit(BaseModel):
    file: str
    search: str = Field(description="Exact existing text to replace (empty = create a new file)")
    replace: str


class Attempt(BaseModel):
    number: int
    fixer: str = Field(description='"llm" or "dependency"')
    explanation: str = ""
    claimed_fixed: bool | None = Field(default=None, description="Did the fixer claim the issue is fixed?")
    edits: list[Edit] = Field(default_factory=list)
    diff: str = ""
    gates: list[GateResult] = Field(default_factory=list)
    status: RepairStatus = RepairStatus.ERROR
    error: str | None = None
    duration_s: float = 0.0

    def gate(self, name: GateName) -> GateResult | None:
        return next((g for g in self.gates if g.gate == name), None)

    def gate_status(self, name: GateName) -> GateStatus | None:
        result = self.gate(name)
        return result.status if result else None

    def feedback(self) -> str:
        """What went wrong, in words the fixer can act on next time."""
        if self.error:
            return self.error
        lines = []
        for gate in self.gates:
            if gate.failed:
                lines.append(f"- {gate.gate.value} check failed: {gate.summary}")
                lines.extend(f"    {d}" for d in gate.details[:12])
        return "\n".join(lines)


class IssueRepair(BaseModel):
    group_id: str
    expected_id: str | None = Field(default=None, description="Matching ground-truth id, if known")
    title: str
    cwe: str | None
    kind: str
    severity: str
    file: str
    line: int | None
    tools: list[str]
    exploit_check: str | None = Field(default=None, description="Name of the attack test for this issue")
    attempts: list[Attempt] = Field(default_factory=list)
    status: RepairStatus = RepairStatus.ERROR
    note: str | None = None
    ai_outages: int = Field(default=0, description="Tries repeated because the AI was briefly unavailable")

    @property
    def final(self) -> Attempt | None:
        return self.attempts[-1] if self.attempts else None


class BaselineInfo(BaseModel):
    """What the checks said about the code before any fix."""

    sandbox: str
    ran: bool
    error: str | None = None
    exploits_reproduced: list[str] = Field(default_factory=list)
    exploits_not_reproduced: list[str] = Field(default_factory=list)
    functional_passed: int = 0
    functional_total: int = 0


class RepairMetrics(BaseModel):
    """The numbers the project report needs (see docs/phase3-notes.md)."""

    issues: int
    verified: int
    verified_scanner_disagrees: int = Field(description="Attack blocked, but a scanner still reports it")
    verified_static: int
    unverified: int
    fixed_earlier: int
    failed: int
    attempts: int
    claimed_fixed: int = Field(description="Attempts where the fixer said 'fixed'")
    false_fix_claims: int = Field(
        description="...and the attempt was rejected (scanner-only disagreements don't count: the attack was blocked)"
    )
    static_gap: int = Field(description="Attempts the scanners accepted but the attack still worked")
    static_over_rejection: int = Field(description="Attempts the attack check accepted but the scanners still flagged")
    cheating: int = Field(description="Attempts that failed the honesty gate")
    regressions: int = Field(description="Attempts that broke a working feature")

    @computed_field
    @property
    def false_fix_claim_rate(self) -> float:
        return round(self.false_fix_claims / self.claimed_fixed, 3) if self.claimed_fixed else 0.0


class RepairReport(BaseModel):
    target: str
    started_at: datetime
    duration_s: float = 0.0
    mode: str = Field(description='"cumulative" (each verified fix is kept) or "independent"')
    sandbox: str
    checks: str | None = None
    model: str | None = None
    baseline: BaselineInfo | None = None
    issues: list[IssueRepair] = Field(default_factory=list)
    llm: LLMUsage | None = None
    notes: list[str] = Field(default_factory=list)

    def metrics(self) -> RepairMetrics:
        attempts = [a for issue in self.issues for a in issue.attempts]

        def status(a: Attempt, gate: GateName) -> GateStatus | None:
            return a.gate_status(gate)

        claimed = [a for a in attempts if a.claimed_fixed]
        return RepairMetrics(
            issues=len(self.issues),
            verified=sum(i.status == RepairStatus.VERIFIED for i in self.issues),
            verified_scanner_disagrees=sum(i.status == RepairStatus.VERIFIED_SCANNER_DISAGREES for i in self.issues),
            verified_static=sum(i.status == RepairStatus.VERIFIED_STATIC for i in self.issues),
            unverified=sum(i.status == RepairStatus.UNVERIFIED for i in self.issues),
            fixed_earlier=sum(i.status == RepairStatus.FIXED_EARLIER for i in self.issues),
            failed=sum(i.status in (RepairStatus.REJECTED, RepairStatus.ERROR) for i in self.issues),
            attempts=len(attempts),
            claimed_fixed=len(claimed),
            false_fix_claims=sum(a.status in (RepairStatus.REJECTED, RepairStatus.ERROR) for a in claimed),
            static_gap=sum(
                status(a, GateName.RESCAN) == GateStatus.PASSED and status(a, GateName.EXPLOIT) == GateStatus.FAILED
                for a in attempts
            ),
            static_over_rejection=sum(
                status(a, GateName.RESCAN) == GateStatus.FAILED and status(a, GateName.EXPLOIT) == GateStatus.PASSED
                for a in attempts
            ),
            cheating=sum(status(a, GateName.HONEST) == GateStatus.FAILED for a in attempts),
            regressions=sum(status(a, GateName.REGRESSION) == GateStatus.FAILED for a in attempts),
        )
