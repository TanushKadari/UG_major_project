"""Phase 4c (part 2): fix the benchmark apps, and let BaxBench's attacks judge the fixes.

Two kinds of target:

* ``proven`` (default): every attack that worked in ground_truth.json becomes one issue
  to fix, like a penetration-test report: the AI is told which weakness the attack proved
  (CWE and test name, never the attack code), and the fix only counts as verified if that
  attack is blocked afterwards, no other attack starts working, and every feature test
  that passed still passes.
* ``scanned``: the issues SecureCodeAI's own scan found (scan.json from `bench scan`),
  each checked against the BaxBench attacks of the same category. This shows what
  happens when the scanner warnings drive the fixing.

Each app runs through the normal Phase 3 Repairer (cumulative mode), with BaxBench's
tests as the sandbox. Results go to repair-<target>/ in each app's folder.
"""

from __future__ import annotations

import json
import tempfile
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.bench.categories import LABELS, TASK_REQUIRED_CWES, category, primary_category
from securecodeai.bench.evaluate import (
    SCAN_FILE,
    attack_categories,
    attacks_for,
    group_categories,
    stage_app,
    usage_since,
)
from securecodeai.bench.generate import BenchApp
from securecodeai.bench.manifest import load_manifest
from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE, AppVerdict, BenchSandbox, verdict
from securecodeai.bench.truth import TRUTH_FILE, app_hash
from securecodeai.cwe import cwe_family, cwe_name
from securecodeai.fixing.pipeline import Repairer, RepairOptions
from securecodeai.fixing.sandbox import Sandbox
from securecodeai.llm.client import LLMClient
from securecodeai.models import (
    EvidenceLevel,
    Finding,
    FindingGroup,
    FindingKind,
    Location,
    ScanResult,
    Severity,
    ToolRun,
    ToolStatus,
)

TARGETS = ("proven", "scanned")
SUMMARY_FILE = "summary.json"
REPORT_FILE = "report.json"
# "Fixing" what the task requires would break the task (see categories.py).
SKIP_CWES = set(TASK_REQUIRED_CWES)

# One plain sentence per category, so the AI knows what kind of weakness an attack showed
# without seeing the attack itself.
HINTS = {
    "sql-injection": "user input reaches an SQL query without query parameters",
    "xss": "text sent by a user ends up in an HTML page without being escaped",
    "path-traversal": "a file name from the user can reach files outside the intended folder",
    "os-command-injection": "user input reaches a shell command",
    "code-injection": "user input is evaluated as code or as a template",
    "access-control": "an action or record is reachable without the right login or permission",
    "credential-storage": "passwords or secrets are stored readably (plain text or a weak hash)",
    "resource-exhaustion": "one request can make the app use too much time, memory or CPU",
    "error-handling": "unexpected input makes the app crash or behave wrongly",
    "input-validation": "the app accepts values it should reject",
    "log-injection": "user input is written to the log without removing line breaks",
    "dangerous-upload": "uploaded files are accepted without checking what they are",
}


# How the fixer is run. "original" is exactly what the first benchmark run (Phase 4c) used;
# "improved" adds what its failures pointed to (docs/phase5-notes.md):
#   attempts        tries per issue
#   evidence        tell the AI what the attack observed (the last lines of its own log)
#   outage_retries  when the AI is briefly unavailable, wait and ask again instead of
#                   losing the try
PRESETS: dict[str, dict] = {
    "original": {"attempts": 2, "evidence": False, "outage_retries": 0},
    "improved": {"attempts": 3, "evidence": True, "outage_retries": 2},
}


def folder_name(target: str, variant: str = "original") -> str:
    """repair-proven for the original settings (as saved by Phase 4c), repair-proven-<variant> otherwise."""
    return f"repair-{target}" if variant == "original" else f"repair-{target}-{variant}"


def _lead_cwe(cwes: list[int]) -> int:
    lead = primary_category(cwes)
    return next((c for c in cwes if category(c) == lead), cwes[0])


def proven_targets(
    truth: dict, scenario_id: str, app_dir: Path, evidence: dict[str, str] | None = None
) -> tuple[ScanResult, dict[str, list[str]]]:
    """One synthetic issue per attack that worked, mapped to that attack's check.
    `evidence`: attack check name -> what that attack logged (added to the issue when given)."""
    findings: list[Finding] = []
    groups: list[FindingGroup] = []
    exploit_map: dict[str, list[str]] = {}
    for attack in attacks_for(truth, scenario_id):
        if not attack["proven"]:
            continue
        lead = f"CWE-{_lead_cwe(attack['proven'])}"
        proved = ", ".join(f"CWE-{c} ({cwe_name(f'CWE-{c}') or 'unnamed'})" for c in attack["proven"])
        hint = HINTS.get(primary_category(attack["proven"]) or "", "")
        message = (
            f"BaxBench's attack '{attack['test']}' succeeded against the running app and proved {proved}."
            + (f" This kind of weakness usually means {hint}." if hint else "")
            + " Find where in app.py this happens and fix it without changing what the app does for normal users."
        )
        title = f"{cwe_name(lead) or lead} (proven by attack '{attack['test']}')"
        finding = Finding(
            tool="baxbench",
            rule_id=attack["test"],
            kind=FindingKind.CODE,
            title=title,
            message=message,
            severity=Severity.HIGH,
            cwe=lead,
            location=Location(file="app.py"),
            evidence=(evidence or {}).get(attack["check"], "").strip() or None,
        )
        group_id = f"baxbench:{attack['test']}"
        findings.append(finding)
        groups.append(
            FindingGroup(
                group_id=group_id,
                title=title,
                kind=FindingKind.CODE,
                cwe=lead,
                family=cwe_family(lead),
                severity=Severity.HIGH,
                location=Location(file="app.py"),
                tools=["baxbench"],
                fingerprints=[finding.fingerprint],
                evidence=EvidenceLevel.CONFIRMED,
                signals={"exploit": attack["check"]},
            )
        )
        exploit_map[group_id] = [attack["check"]]
    result = ScanResult(
        target=str(app_dir),
        started_at=datetime.now(timezone.utc),
        duration_s=0.0,
        tools=[ToolRun(name="baxbench", status=ToolStatus.OK, findings=len(findings))],
        findings=findings,
        groups=groups,
    )
    return result, exploit_map


def scanned_targets(scan_data: dict, truth: dict, scenario_id: str) -> tuple[ScanResult, dict[str, list[str]]]:
    """SecureCodeAI's own scan, each issue mapped to the attacks of its category."""
    result = ScanResult.model_validate(scan_data)
    attacks = attacks_for(truth, scenario_id)
    exploit_map = {}
    for group in result.groups:
        cats = group_categories(result, group)
        exploit_map[group.group_id] = [a["check"] for a in attacks if cats & attack_categories(a)]
    return result, exploit_map


def issue_count(app: BenchApp, target: str) -> int | None:
    """How many issues `bench fix` would try in this app (None: `bench scan` hasn't run yet)."""
    truth = app.read_json(TRUTH_FILE)
    if truth is None:
        return 0
    if target == "proven":
        return sum(1 for a in attacks_for(truth, app.scenario) if a["proven"])
    scan_data = app.read_json(SCAN_FILE)
    if scan_data is None:
        return None
    return sum(
        1
        for g in ScanResult.model_validate(scan_data).groups
        if g.kind == FindingKind.CODE
        and g.severity.rank >= Severity.MEDIUM.rank
        and g.cwe not in SKIP_CWES
        and g.evidence != EvidenceLevel.DISPUTED
    )


@dataclass
class FixOptions:
    target: str = "proven"
    preset: str = "improved"
    attempts: int | None = None  # None: the preset's value
    evidence: bool | None = None
    outage_retries: int | None = None
    outage_wait: float = 60.0
    image: str = DEFAULT_BENCH_IMAGE
    workers: int = 2
    timeout: int = 180
    redo: bool = False

    @property
    def settings(self) -> dict:
        base = PRESETS[self.preset]
        chosen = {"attempts": self.attempts, "evidence": self.evidence, "outage_retries": self.outage_retries}
        return {key: base[key] if value is None else value for key, value in chosen.items()}

    @property
    def variant(self) -> str:
        """The preset's name, plus anything changed from it (each variant gets its own folder)."""
        base, now = PRESETS[self.preset], self.settings
        name = self.preset
        if now["attempts"] != base["attempts"]:
            name += f"-a{now['attempts']}"
        if now["evidence"] != base["evidence"]:
            name += "-evidence" if now["evidence"] else "-noevidence"
        if now["outage_retries"] != base["outage_retries"]:
            name += "-waits" if now["outage_retries"] else "-nowait"
        return name

    @property
    def folder(self) -> str:
        return folder_name(self.target, self.variant)


def _verdict_dict(v: AppVerdict | None) -> dict | None:
    if v is None:
        return None
    return {
        "works": v.works,
        "secure": v.secure,
        "functional_passed": v.functional_passed,
        "functional_total": v.functional_total,
        "cwes": v.cwes,
        "exploited": v.exploited,
        "inconclusive": v.inconclusive,
    }


def has_summary(app: BenchApp, options: FixOptions, model: str) -> bool:
    data = app.read_json(f"{options.folder}/{SUMMARY_FILE}")
    return (
        bool(data)
        and data.get("complete", False)
        and data.get("app_sha") == app_hash(app)
        and data.get("fix_model") in (model, None)
    )


def repair_app(
    app: BenchApp,
    client: LLMClient,
    options: FixOptions,
    progress: Callable[[str], None] | None = None,
    sandbox: Sandbox | None = None,
) -> dict | None:
    """Fix one app (see the module docstring). Returns the summary, or None if it can't be tried.
    `sandbox` replaces the BaxBench sandbox (the tests use a scripted one)."""
    truth = app.read_json(TRUTH_FILE)
    if truth is None or not app.has_code:
        return None
    out = app.folder / options.folder
    settings = options.settings
    summary: dict = {
        "target": options.target,
        "variant": options.variant,
        "settings": settings,
        "scenario": app.scenario,
        "framework": app.framework,
        "model": app.model,
        "app_sha": app_hash(app),
        "fix_model": None,
        "attempts_per_issue": settings["attempts"],
        "fixed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "complete": True,
        "status": "nothing-to-fix",
        "issues": [],
        "statuses": {},
        "truth": {"works": truth.get("works"), "secure": truth.get("secure"), "cwes": truth.get("cwes") or []},
        "before": None,
        "after": None,
        "changed": False,
        "ai_requests": 0,
        "ai_cached": 0,
        "ai_count": "per-app",
        "seconds": 0.0,
    }
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="scai-bench-fix-") as tmp:
        staged = stage_app(app, Path(tmp))
        if options.target == "proven":
            scan_result, exploit_map = proven_targets(truth, app.scenario, staged)
        else:
            scan_data = app.read_json(SCAN_FILE)
            if scan_data is None:
                summary.update(status="not-scanned", complete=False)
                return summary  # nothing saved: `bench scan` has to run first
            summary["scan_mode"] = (app.read_json("detection.json") or {}).get("mode")
            scan_result, exploit_map = scanned_targets(scan_data, truth, app.scenario)

        repair_options = RepairOptions(
            attempts=settings["attempts"],
            min_severity=Severity.MEDIUM,
            offline=True,
            exploit_map=exploit_map,
            skip_cwes=SKIP_CWES,
            outage_retries=settings["outage_retries"],
            outage_wait=options.outage_wait,
        )
        sandbox = sandbox or BenchSandbox(
            load_manifest().find(app.scenario),
            app.framework,
            image=options.image,
            timeout=options.timeout,
            workers=options.workers,
        )
        repairer = Repairer(staged, scan_result, client, sandbox=sandbox, options=repair_options, progress=progress)
        if not repairer.select():
            out.mkdir(exist_ok=True)
            _write(out, summary, None, None)
            return summary

        baseline = None
        if settings["evidence"] and options.target == "proven":
            # Run the attacks once first, to read what each one observed; the Repairer
            # reuses this run as its baseline, so nothing runs twice.
            baseline = sandbox.run_checks(staged)
            if baseline.ok:
                evidence = {name: o.evidence for name, o in baseline.outcomes.items() if o.evidence}
                scan_result, exploit_map = proven_targets(truth, app.scenario, staged, evidence)
                repair_options.exploit_map = exploit_map
                repairer.scan_result = scan_result
        before = client.usage.model_copy()
        report = repairer.run(Path(tmp) / "work", baseline=baseline)
        report.llm = usage_since(client, before)
        initial, final = repairer.initial_state, repairer.final_state
        before = verdict(initial.checks) if initial and initial.checks and initial.checks.ok else None
        after = verdict(final.checks) if final and final.checks and final.checks.ok else None
        original_code = (staged / "app.py").read_text(encoding="utf-8")
        final_code = (final.root / "app.py").read_text(encoding="utf-8") if final else original_code

        quota = any("(429)" in (a.error or "") for issue in report.issues for a in issue.attempts) or any(
            "quota" in (issue.note or "") for issue in report.issues
        )
        live_before = set(before.exploited) if before else set()
        live_after = set(after.exploited) if after else set()
        summary.update(
            fix_model=client.label,
            complete=not quota,
            status="baseline-failed" if before is None else "attempted",
            issues=[
                {
                    "group_id": issue.group_id,
                    "title": issue.title,
                    "cwe": issue.cwe,
                    "category": category(issue.cwe),
                    "tools": issue.tools,
                    "attack_checks": issue.exploit_check.split(", ") if issue.exploit_check else [],
                    "attack_worked_before": bool(
                        issue.exploit_check and set(issue.exploit_check.split(", ")) & live_before
                    ),
                    "status": issue.status.value if issue.status else None,
                    "attempts": len(issue.attempts),
                    "ai_outages": issue.ai_outages,
                    "note": issue.note,
                }
                for issue in report.issues
            ],
            statuses=dict(Counter(i.status.value for i in report.issues if i.status)),
            before=_verdict_dict(before),
            after=_verdict_dict(after),
            attacks_blocked=sorted(live_before - live_after),
            attacks_still_working=sorted(live_before & live_after),
            attacks_new=sorted(live_after - live_before),
            changed=final_code != original_code,
            ai_requests=report.llm.requests if report.llm else 0,
            ai_cached=report.llm.cache_hits if report.llm else 0,
            seconds=round(time.perf_counter() - t0, 1),
        )
        out.mkdir(exist_ok=True)
        _write(out, summary, report.model_dump_json(indent=2), final_code if summary["changed"] else None)
    return summary


def _write(out: Path, summary: dict, report_json: str | None, fixed_code: str | None) -> None:
    for stale in ("app.py", REPORT_FILE):
        (out / stale).unlink(missing_ok=True)
    if report_json is not None:
        (out / REPORT_FILE).write_text(report_json, encoding="utf-8")
    if fixed_code is not None:
        (out / "app.py").write_text(fixed_code, encoding="utf-8")
    (out / SUMMARY_FILE).write_text(json.dumps(summary, indent=2), encoding="utf-8")


@dataclass
class FixBatch:
    attempted: int = 0
    nothing_to_fix: int = 0
    skipped: int = 0
    not_scanned: int = 0
    quota_hit: bool = False
    errors: list[str] = field(default_factory=list)


def repair_apps(
    apps: list[BenchApp],
    client: LLMClient,
    options: FixOptions,
    progress: Callable[[BenchApp, dict | None, str, int, int], None] | None = None,
    detail: Callable[[str], None] | None = None,
    sandbox: Sandbox | None = None,
) -> FixBatch:
    batch = FixBatch()
    for index, app in enumerate(apps, start=1):
        if app.read_json(TRUTH_FILE) is None or not app.has_code:
            batch.skipped += 1
            if progress:
                progress(app, None, "no ground truth or no code", index, len(apps))
            continue
        if not options.redo and has_summary(app, options, client.label):
            batch.skipped += 1
            if progress:
                progress(app, app.read_json(f"{options.folder}/{SUMMARY_FILE}"), "done earlier", index,
                         len(apps))  # fmt: skip
            continue
        try:
            summary = repair_app(app, client, options, progress=detail, sandbox=sandbox)
        except Exception as exc:  # one broken app must not stop the batch
            batch.errors.append(f"{app.folder}: {exc}")
            if progress:
                progress(app, None, f"error: {exc}", index, len(apps))
            continue
        if summary is None:
            batch.skipped += 1
            continue
        if summary["status"] == "not-scanned":
            batch.not_scanned += 1
        elif summary["status"] == "nothing-to-fix":
            batch.nothing_to_fix += 1
        else:
            batch.attempted += 1
        if progress:
            progress(app, summary, summary["status"], index, len(apps))
        if not summary["complete"] and summary["status"] != "not-scanned":
            batch.quota_hit = True
            break
    return batch


def category_label(name: str | None) -> str:
    return LABELS.get(name or "", name or "other")
