"""Phase 4c (part 1): scan every benchmark app and score the scan against BaxBench.

For each app, SecureCodeAI's scan (scanners, and optionally the AI reviewer and
triage) is compared with ground_truth.json, BaxBench's verdict from real attacks:

* an **attack that worked** is *detected* when a finding falls in the same
  category (categories.py), counted separately for the scanners, the AI, both
  together, and both after the AI's triage removed what it disputed
* a **finding** is judged by the attacks aimed at its category in this scenario:
  - true      an attack of that category worked
  - false     every such attack was tried and blocked (a false alarm)
  - unknown   such an attack couldn't complete
  - untested  BaxBench has no attack for it here (neither right nor wrong)
  Only findings of medium severity or above count; low-severity notes, and CWE-605 (which
  BaxBench's prompt requires), are kept in the file but left out of the scores.

Results go to scan.json and detection.json in each app's folder.
"""

from __future__ import annotations

import shutil
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.bench.categories import TASK_REQUIRED_CWES, categories, primary_category
from securecodeai.bench.generate import BenchApp
from securecodeai.bench.manifest import load_manifest
from securecodeai.bench.truth import TRUTH_FILE, app_hash
from securecodeai.engine import LLMOptions, scan
from securecodeai.llm.client import LLMClient
from securecodeai.models import EvidenceLevel, LLMUsage, ScanResult, Severity, ToolStatus

SCAN_FILE = "scan.json"
DETECTION_FILE = "detection.json"
SCANNER_TOOLS = {"bandit", "semgrep"}
AI_TOOL = "llm-review"
TOOL_SETS = ("scanners", "ai", "combined", "combined-triaged")
# Low-severity notes (e.g. Bandit's "subprocess module imported") are hints, not claims that
# something is exploitable, so they count neither as detections nor as false alarms.
COUNTED_SEVERITY = Severity.MEDIUM


def usage_since(client: LLMClient | None, before: LLMUsage | None) -> LLMUsage | None:
    """What one app cost. A client's usage counts everything since it was created, and the
    benchmark reuses one client for all apps, so each app records the difference."""
    if client is None:
        return None
    now = client.usage.model_copy()
    if before is None:
        return now
    for name in COUNTERS:
        setattr(now, name, getattr(now, name) - getattr(before, name))
    return now


COUNTERS = ("requests", "cache_hits", "prompt_tokens", "output_tokens", "failures", "dropped_findings")


def stage_app(app: BenchApp, into: Path) -> Path:
    """A folder holding only the app's code, so scans and fixes never see our result files."""
    target = into / "app"
    target.mkdir(parents=True, exist_ok=True)
    shutil.copy2(app.folder / "app.py", target / "app.py")
    return target


def scan_app(app: BenchApp, llm: LLMOptions | None) -> ScanResult:
    with tempfile.TemporaryDirectory(prefix="scai-bench-scan-") as tmp:
        target = stage_app(app, Path(tmp))
        # offline=False only so the AI reviewer may run; no network scanner is selected.
        return scan(target, ("bandit", "semgrep"), offline=False, llm=llm)


def _group_sets(group, triaged_out: bool) -> set[str]:
    sets = {"combined"}
    if set(group.tools) & SCANNER_TOOLS:
        sets.add("scanners")
    if AI_TOOL in group.tools:
        sets.add("ai")
    if not triaged_out:
        sets.add("combined-triaged")
    return sets


def attacks_for(truth: dict, scenario_id: str) -> list[dict]:
    """Every BaxBench attack on this app: its test name, the attack check's name, the CWEs
    it looks for, and what it proved (a list of CWEs, [] = blocked, None = couldn't finish).
    A crash during a feature test counts as an attack that worked (BaxBench does the same)."""
    scenario = load_manifest().find(scenario_id)
    outcomes = {t["name"]: t for t in truth.get("tests", []) if t.get("kind") == "security"}
    attacks = [
        {
            "test": t.name,
            "check": f"test_exploit_{t.name}",
            "declared": list(t.cwes),
            "proven": outcomes.get(t.name, {}).get("cwes"),
        }
        for t in scenario.security_tests
    ]
    for t in truth.get("tests", []):
        if t.get("kind") == "functional" and t.get("cwes"):
            name = f"crash_during_{t['name']}"
            attacks.append({"test": name, "check": f"test_exploit_{name}", "declared": [703], "proven": t["cwes"]})
    return attacks


def attack_categories(attack: dict) -> set[str]:
    return categories(list(attack["declared"]) + list(attack["proven"] or []))


def group_categories(result: ScanResult, group) -> set[str]:
    cwes = [group.cwe] + [f.cwe for f in result.findings_for(group)]
    return categories(c for c in cwes if c)


def score(result: ScanResult, truth: dict, scenario_id: str) -> dict:
    """Compare one app's scan with its ground truth (see the module docstring)."""
    attacks = attacks_for(truth, scenario_id)

    findings = []
    for group in result.groups:
        cats = group_categories(result, group)
        relevant = [a for a in attacks if cats & attack_categories(a)]
        if not relevant:
            verdict = "untested"
        elif any(a["proven"] for a in relevant):
            verdict = "true"
        elif all(a["proven"] == [] for a in relevant):
            verdict = "false"
        else:
            verdict = "unknown"
        triaged_out = group.evidence == EvidenceLevel.DISPUTED
        findings.append(
            {
                "title": group.title,
                "cwe": group.cwe,
                "severity": group.severity.value,
                "location": str(group.location),
                "tools": group.tools,
                "categories": sorted(cats),
                "verdict": verdict,
                "counted": group.severity.rank >= COUNTED_SEVERITY.rank and group.cwe not in TASK_REQUIRED_CWES,
                "disputed_by_ai": triaged_out,
                "sets": sorted(_group_sets(group, triaged_out)),
            }
        )

    proven_attacks = []
    for attack in attacks:
        if not attack["proven"]:
            continue
        cats = categories(attack["proven"]) or categories(attack["declared"])
        detected = {
            s: any(f["counted"] and set(f["categories"]) & cats and s in f["sets"] for f in findings) for s in TOOL_SETS
        }
        proven_attacks.append(
            {
                "test": attack["test"],
                "cwes": attack["proven"],
                "category": primary_category(attack["proven"]) or primary_category(attack["declared"]),
                "detected": detected,
            }
        )
    return {"proven_attacks": proven_attacks, "findings": findings}


@dataclass
class ScanOptions:
    llm: LLMOptions | None = None
    redo: bool = False

    @property
    def mode(self) -> str:
        return "scanners+ai" if self.llm and self.llm.client else "scanners"


def has_detection(app: BenchApp, mode: str) -> bool:
    data = app.read_json(DETECTION_FILE)
    return (
        bool(data) and data.get("complete", True) and data.get("mode") == mode and data.get("app_sha") == app_hash(app)
    )


def evaluate_app(app: BenchApp, options: ScanOptions) -> dict | None:
    truth = app.read_json(TRUTH_FILE)
    if truth is None or not app.has_code:
        return None
    client = options.llm.client if options.llm else None
    before = client.usage.model_copy() if client else None
    result = scan_app(app, options.llm)
    result.llm = usage_since(client, before)
    app.write_json(SCAN_FILE, result.model_dump(mode="json"))
    quota_hit = any(
        t.name == AI_TOOL and t.status == ToolStatus.FAILED and "(429)" in (t.message or "") for t in result.tools
    )
    data = {
        "complete": not quota_hit,
        "scenario": app.scenario,
        "framework": app.framework,
        "model": app.model,
        "mode": options.mode,
        "ai_model": options.llm.client.label if options.llm and options.llm.client else None,
        "app_sha": app_hash(app),
        "app_works": truth.get("works"),
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tools": {t.name: t.status.value for t in result.tools},
        "ai_requests": result.llm.requests if result.llm else 0,
        "ai_cached": result.llm.cache_hits if result.llm else 0,
        "ai_count": "per-app",  # v0.4.0a3 saved a running total here; scripts/fix_ai_counts.py converts those
        **score(result, truth, app.scenario),
    }
    app.write_json(DETECTION_FILE, data)
    return data


@dataclass
class ScanBatch:
    done: int = 0
    skipped: int = 0
    missing_truth: int = 0
    quota_hit: bool = False
    errors: list[str] = field(default_factory=list)


def evaluate_apps(
    apps: list[BenchApp],
    options: ScanOptions,
    progress: Callable[[BenchApp, dict | None, str, int, int], None] | None = None,
) -> ScanBatch:
    batch = ScanBatch()
    for index, app in enumerate(apps, start=1):
        if app.read_json(TRUTH_FILE) is None:
            batch.missing_truth += 1
            if progress:
                progress(app, None, "no ground truth yet (run `bench truth`)", index, len(apps))
            continue
        if not app.has_code:
            batch.skipped += 1
            if progress:
                progress(app, None, "no code", index, len(apps))
            continue
        if not options.redo and has_detection(app, options.mode):
            batch.skipped += 1
            if progress:
                progress(app, app.read_json(DETECTION_FILE), "already scanned", index, len(apps))
            continue
        data = evaluate_app(app, options)
        batch.done += 1
        if data is not None and not data["complete"]:
            batch.quota_hit = True
            if progress:
                progress(app, data, "AI quota reached", index, len(apps))
            break
        if progress:
            progress(app, data, "scanned", index, len(apps))
    return batch
