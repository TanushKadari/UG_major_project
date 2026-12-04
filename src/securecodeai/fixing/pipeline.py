"""Phase 3 pipeline: fix each issue, then prove the fix with the gates.

    original project ──copy──▶ working copy ("current state")
                                   │
             for each issue:       ▼
               fixer proposes edits ──▶ candidate copy ──▶ gates
                     ▲                                       │
                     └──── feedback (why it was rejected) ◀──┘  up to N attempts

Nothing ever touches the user's folder. In "cumulative" mode (the default)
each verified fix is kept, so later fixes build on it and the end result is
one fully patched copy. In "independent" mode every issue is fixed starting
from the original code, which gives cleaner per-issue numbers for experiments.

Only verified fixes (verified, verified-scanner-disagrees, verified-static) are kept. Unverified
ones are saved as patches for a human to review, never applied silently.
"""

from __future__ import annotations

import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.engine import scan
from securecodeai.fixing.edits import EditError, apply_edits, copy_project, map_line, unified_diff
from securecodeai.fixing.gates import (
    STATIC_CODE_TOOLS,
    apply_gate,
    exploit_gate,
    honest_gate,
    regression_gate,
    rescan_gate,
    same_issue,
)
from securecodeai.fixing.generator import DependencyFixer, LLMFixer, Proposal
from securecodeai.fixing.models import (
    ACCEPTED,
    Attempt,
    BaselineInfo,
    GateName,
    GateResult,
    GateStatus,
    IssueRepair,
    RepairReport,
    RepairStatus,
)
from securecodeai.fixing.sandbox import EXPLOIT_PREFIX, Sandbox, SandboxRun
from securecodeai.groundtruth import GroundTruth, issue_matches
from securecodeai.llm.client import LLMClient, is_transient_error
from securecodeai.models import EvidenceLevel, FindingGroup, FindingKind, Location, ScanResult, Severity

CODE_TOOLS = ("bandit", "semgrep")
DEPENDENCY_SCAN_TOOLS = ("deps", "packages")

Progress = Callable[[str], None]


@dataclass
class RepairOptions:
    attempts: int = 3
    min_severity: Severity = Severity.MEDIUM
    only: list[str] = field(default_factory=list)  # expected ids or group ids; empty = all
    include_disputed: bool = False
    independent: bool = False
    offline: bool = False
    strict: bool = False  # also require the scanners to agree when the attack is proven blocked
    # Which attack checks belong to which issue (group_id -> check names). When set, it
    # replaces the expected-id naming rule; the benchmark uses it for BaxBench's attacks.
    exploit_map: dict[str, list[str]] | None = None
    skip_cwes: set[str] = field(default_factory=set)  # never try to fix these (e.g. required by the task)
    # When the AI is briefly unavailable (no connection, overloaded), wait and ask again this
    # many times before counting it as a failed attempt. 0 = count it straight away.
    outage_retries: int = 0
    outage_wait: float = 60.0


@dataclass
class _State:
    """The code as it stands now, and what the scanners and checks say about it."""

    root: Path
    code_scan: ScanResult
    dependency_scan: ScanResult | None
    checks: SandboxRun | None


@dataclass
class _Candidate:
    attempt: Attempt
    root: Path | None = None
    code_scan: ScanResult | None = None
    dependency_scan: ScanResult | None = None
    checks: SandboxRun | None = None


def exploit_name(expected_id: str) -> str:
    return EXPLOIT_PREFIX + expected_id.replace("-", "_")


def decide(gates: list[GateResult], strict: bool = False) -> RepairStatus:
    status = {g.gate: g.status for g in gates}
    failed = [g for g in gates if g.failed]
    if failed:
        # Dynamic proof beats a scanner that can't follow the fix: if the real attack is
        # blocked, nothing broke, nothing cheats, and the ONLY complaint is that a scanner
        # still reports the same issue (not a new one), the fix is accepted, and labelled.
        scanner_only = (
            len(failed) == 1
            and failed[0].gate == GateName.RESCAN
            and failed[0].reason == "still-reported"
            and status.get(GateName.EXPLOIT) == GateStatus.PASSED
        )
        if scanner_only and not strict:
            return RepairStatus.VERIFIED_SCANNER_DISAGREES
        return RepairStatus.REJECTED
    if status.get(GateName.EXPLOIT) == GateStatus.PASSED:
        return RepairStatus.VERIFIED
    if status.get(GateName.RESCAN) == GateStatus.PASSED:
        return RepairStatus.VERIFIED_STATIC
    return RepairStatus.UNVERIFIED


class Repairer:
    def __init__(
        self,
        target: Path,
        scan_result: ScanResult,
        llm: LLMClient | None,
        sandbox: Sandbox | None = None,
        checks_dir: Path | None = None,
        truth: GroundTruth | None = None,
        options: RepairOptions | None = None,
        progress: Progress | None = None,
        max_chars: int = 100_000,
    ) -> None:
        self.target = target.resolve()
        self.scan_result = scan_result
        self.llm = llm
        self.sandbox = sandbox
        self.checks_dir = checks_dir.resolve() if checks_dir else None
        self.truth = truth
        self.options = options or RepairOptions()
        self.progress = progress or (lambda _message: None)
        self.llm_fixer = LLMFixer(llm, max_chars=max_chars) if llm is not None else None
        self.dependency_fixer = DependencyFixer()
        # After run(): the original code and the final code (both under its workdir), each with
        # its scan and attack-check results. The benchmark reads these for its before/after.
        self.initial_state: _State | None = None
        self.final_state: _State | None = None
        self.sleep = time.sleep  # replaced in tests

    # --- selecting issues -------------------------------------------------------------------

    def select(self) -> list[tuple[FindingGroup, str | None]]:
        """The issues to fix, each with its ground-truth id (if known)."""
        opts = self.options
        groups = [
            g
            for g in self.scan_result.groups
            if g.cwe not in opts.skip_cwes
            and g.severity.rank >= opts.min_severity.rank
            and (opts.include_disputed or g.evidence != EvidenceLevel.DISPUTED)
            and not (opts.offline and g.kind == FindingKind.DEPENDENCY)
        ]
        ids: dict[str, str] = {}
        if self.truth:
            used: set[str] = set()
            for item in self.truth.expected:
                hit = next((g for g in groups if g.group_id not in used and issue_matches(item, g)), None)
                if hit is not None:
                    used.add(hit.group_id)
                    ids[hit.group_id] = item.id
        selected = [(g, ids.get(g.group_id)) for g in groups]
        if opts.only:
            wanted = set(opts.only)
            selected = [(g, i) for g, i in selected if g.group_id in wanted or (i and i in wanted)]
        # Code first (they get the sandbox), then dependencies; most severe first within each.
        selected.sort(key=lambda gi: (gi[0].kind != FindingKind.CODE, -gi[0].severity.rank))
        return selected

    # --- scanning and checking one copy ---------------------------------------------------------

    def _code_scan(self, root: Path) -> ScanResult:
        return scan(root, CODE_TOOLS, offline=True, strict=True)

    def _dependency_scan(self, root: Path) -> ScanResult | None:
        if self.options.offline:
            return None
        return scan(root, DEPENDENCY_SCAN_TOOLS, offline=False)

    def _checks(self, root: Path) -> SandboxRun | None:
        if self.sandbox is None or (self.checks_dir is None and self.sandbox.needs_checks_dir):
            return None
        return self.sandbox.run_checks(root, self.checks_dir)

    # --- main loop -------------------------------------------------------------------------

    def run(self, workdir: Path, baseline: SandboxRun | None = None) -> RepairReport:
        """`baseline`: attack-check results for the original code, if the caller already ran
        them (the benchmark does, to read the attacks' evidence); otherwise they are run here."""
        t0 = time.perf_counter()
        workdir.mkdir(parents=True, exist_ok=True)
        original = copy_project(self.target, workdir / "original")
        issues = self.select()
        needs_deps = any(g.kind == FindingKind.DEPENDENCY for g, _ in issues)

        self.progress("Checking the original code (scanners and attack checks)...")
        state = _State(
            root=copy_project(self.target, workdir / "current"),
            code_scan=self._code_scan(original),
            dependency_scan=self._dependency_scan(original) if needs_deps else None,
            checks=baseline if baseline is not None else self._checks(original),
        )
        initial = _State(original, state.code_scan, state.dependency_scan, state.checks)
        self.initial_state, self.final_state = initial, state
        report = RepairReport(
            target=str(self.target),
            started_at=datetime.now(timezone.utc),
            mode="independent" if self.options.independent else "cumulative",
            sandbox=self.sandbox.name if self.sandbox else "none",
            checks=str(self.checks_dir) if self.checks_dir else None,
            model=self.llm.label if self.llm else None,
            baseline=self._baseline_info(state.checks),
        )
        if state.checks is not None and not state.checks.ok:
            report.notes.append(f"Attack checks could not run, so no fix can be fully verified: {state.checks.error}")

        quota_hit = False
        for index, (group, expected_id) in enumerate(issues, start=1):
            label = expected_id or group.title
            if self.options.exploit_map is not None:
                exploits = list(self.options.exploit_map.get(group.group_id, []))
            else:
                exploits = [exploit_name(expected_id)] if expected_id else []
            if initial.checks:
                exploits = [e for e in exploits if e in initial.checks.outcomes]
            repair = IssueRepair(
                group_id=group.group_id,
                expected_id=expected_id,
                title=group.title,
                cwe=group.cwe,
                kind=group.kind.value,
                severity=group.severity.value,
                file=group.location.file,
                line=group.location.start_line,
                tools=group.tools,
                exploit_check=", ".join(exploits) or None,
            )
            report.issues.append(repair)
            base = initial if self.options.independent else state
            current = self._relocate(group, original, base.root)

            if not self.options.independent and self._already_fixed(current, exploits, initial, state):
                repair.status = RepairStatus.FIXED_EARLIER
                repair.note = "an earlier fix in this run already removed this issue"
                self.progress(f"[{index}/{len(issues)}] {label}: already fixed by an earlier fix")
                continue

            fixer = self.dependency_fixer if group.kind == FindingKind.DEPENDENCY else self.llm_fixer
            if fixer is None:
                repair.status = RepairStatus.ERROR
                repair.note = "no AI model configured, so code issues can't be fixed (add GEMINI_API_KEY to .env)"
                self.progress(f"[{index}/{len(issues)}] {label}: skipped (no AI model)")
                continue
            if fixer is self.llm_fixer and quota_hit:
                repair.status = RepairStatus.ERROR
                repair.note = "skipped: the AI's quota ran out earlier in this run (try again later)"
                self.progress(f"[{index}/{len(issues)}] {label}: skipped (AI quota reached)")
                continue

            findings = self.scan_result.findings_for(group)
            feedback: str | None = None
            accepted: _Candidate | None = None
            for number in range(1, self.options.attempts + 1):
                self.progress(f"[{index}/{len(issues)}] {label}: attempt {number}...")
                outages = 0
                while True:
                    candidate = self._attempt(
                        workdir / f"issue{index:02d}-attempt{number}",
                        number,
                        base,
                        current,
                        exploits,
                        fixer,
                        findings,
                        feedback,
                    )
                    error = candidate.attempt.error
                    if not (error and is_transient_error(error) and outages < self.options.outage_retries):
                        break
                    outages += 1
                    repair.ai_outages += 1
                    self.progress(f"[{index}/{len(issues)}] {label}: the AI is unavailable ({error[:80]}); "
                                  f"waiting {self.options.outage_wait:.0f} s, this try doesn't count")  # fmt: skip
                    self.sleep(self.options.outage_wait)
                repair.attempts.append(candidate.attempt)
                self.progress(f"[{index}/{len(issues)}] {label}: attempt {number} -> {candidate.attempt.status.value}")
                if candidate.attempt.status not in (RepairStatus.REJECTED, RepairStatus.ERROR):
                    accepted = candidate
                    break
                if fixer is self.dependency_fixer:
                    break
                if candidate.attempt.error and "(429)" in candidate.attempt.error:
                    quota_hit = True  # retrying now would only burn more failed requests
                    break
                if error and is_transient_error(error) and self.options.outage_retries:
                    continue  # nothing to learn from an outage: the next try gets the same feedback
                feedback = candidate.attempt.feedback()
                if candidate.attempt.diff:
                    feedback += f"\n\nThe rejected fix was:\n```diff\n{candidate.attempt.diff[:3000]}\n```"
            repair.status = repair.attempts[-1].status if repair.attempts else RepairStatus.ERROR

            if accepted and repair.status in ACCEPTED and not self.options.independent and accepted.root:
                shutil.rmtree(state.root)
                shutil.copytree(accepted.root, state.root)
                state.code_scan = accepted.code_scan or state.code_scan
                state.dependency_scan = accepted.dependency_scan or state.dependency_scan
                state.checks = accepted.checks or state.checks

        report.duration_s = round(time.perf_counter() - t0, 2)
        report.llm = self.llm.usage.model_copy() if self.llm else None
        return report

    # --- one attempt ------------------------------------------------------------------------------

    def _attempt(
        self,
        folder: Path,
        number: int,
        base: _State,
        target: FindingGroup,
        exploit: list[str],
        fixer: LLMFixer | DependencyFixer,
        findings: list,
        feedback: str | None,
    ) -> _Candidate:
        t0 = time.perf_counter()
        attempt = Attempt(number=number, fixer=fixer.name)
        candidate = _Candidate(attempt=attempt)

        proposal: Proposal = fixer.propose(base.root, target, findings, feedback)
        attempt.explanation = proposal.explanation
        attempt.claimed_fixed = proposal.claimed_fixed
        attempt.edits = proposal.edits
        if proposal.error:
            attempt.error = proposal.error
            attempt.status = RepairStatus.ERROR
            attempt.duration_s = round(time.perf_counter() - t0, 2)
            return candidate

        if folder.exists():
            shutil.rmtree(folder)
        root = copy_project(base.root, folder)
        try:
            changed = apply_edits(root, proposal.edits)
        except EditError as exc:
            attempt.gates = [apply_gate(root, [], error=str(exc), hints=exc.hints)]
            attempt.status = RepairStatus.REJECTED
            attempt.duration_s = round(time.perf_counter() - t0, 2)
            return candidate
        attempt.diff = unified_diff(base.root, root, changed)
        if not attempt.diff:
            attempt.gates = [apply_gate(root, [], error="the edits did not change anything")]
            attempt.status = RepairStatus.REJECTED
            attempt.duration_s = round(time.perf_counter() - t0, 2)
            return candidate

        gates = [apply_gate(root, changed)]
        if not gates[0].failed:
            gates.append(honest_gate(base.root, root, attempt.diff, changed))
            if target.kind == FindingKind.DEPENDENCY:
                candidate.dependency_scan = self._dependency_scan(root)
                gates.append(
                    rescan_gate(
                        target,
                        base.dependency_scan or self.scan_result,
                        candidate.dependency_scan,
                        base.root,
                        root,
                        skipped_reason="offline: dependency advisories can't be re-checked",
                    )
                )
                skip = "dependency changes are verified by re-scanning, not by running the app"
                gates.append(GateResult(gate=GateName.EXPLOIT, status=GateStatus.SKIPPED, summary=skip))
                gates.append(GateResult(gate=GateName.REGRESSION, status=GateStatus.SKIPPED, summary=skip))
            else:
                candidate.code_scan = self._code_scan(root)
                gates.append(rescan_gate(target, base.code_scan, candidate.code_scan, base.root, root))
                candidate.checks = self._checks(root)
                gates.append(exploit_gate(exploit, base.checks, candidate.checks))
                gates.append(regression_gate(base.checks, candidate.checks))
        attempt.gates = gates
        attempt.status = decide(gates, strict=self.options.strict)
        candidate.root = root
        attempt.duration_s = round(time.perf_counter() - t0, 2)
        return candidate

    # --- helpers -----------------------------------------------------------------------------------

    @staticmethod
    def _relocate(group: FindingGroup, original: Path, current: Path) -> FindingGroup:
        """The same issue, with its line numbers moved to where that code is now."""
        if group.location.start_line is None or original == current:
            return group
        rel = group.location.file
        old, new = _read_lines(original / rel), _read_lines(current / rel)
        if old == new:
            return group
        start, _ = map_line(old, new, group.location.start_line)
        _, end = map_line(old, new, group.location.end_line or group.location.start_line)
        location = Location(file=rel, start_line=start, end_line=max(start, end))
        return group.model_copy(update={"location": location})

    @staticmethod
    def _already_fixed(group: FindingGroup, exploits: list[str], initial: _State, state: _State) -> bool:
        if state.root == initial.root:
            return False
        live = [e for e in exploits if initial.checks and initial.checks.ok and initial.checks.passed(e)]
        if live:
            # The attack is the strongest evidence: if it stopped working, the issue is gone.
            return state.checks is not None and state.checks.ok and not any(state.checks.passed(e) for e in live)
        if group.kind == FindingKind.CODE and set(group.tools) & STATIC_CODE_TOOLS:
            return not any(same_issue(group, g, state.root, state.root) for g in state.code_scan.groups)
        return False

    @staticmethod
    def _baseline_info(run: SandboxRun | None) -> BaselineInfo | None:
        if run is None:
            return None
        functional = run.functional
        return BaselineInfo(
            sandbox=run.sandbox,
            ran=run.ok,
            error=run.error,
            exploits_reproduced=sorted(n for n, o in run.exploits.items() if o.passed),
            exploits_not_reproduced=sorted(n for n, o in run.exploits.items() if not o.passed),
            functional_passed=sum(o.passed for o in functional.values()),
            functional_total=len(functional),
        )


def _read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []
