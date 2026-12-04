"""Phase 4c (part 3): add up a benchmark folder into the project's headline numbers.

Reads ground_truth.json, detection.json and repair-*/summary.json from every app and
writes results/summary.json (every number, for Phase 5's charts) and results/summary.md
(the same as readable tables). Nothing here calls the AI or Docker.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from securecodeai.bench.categories import LABELS, PRIMARY_ORDER
from securecodeai.bench.evaluate import DETECTION_FILE, TOOL_SETS
from securecodeai.bench.generate import iter_apps
from securecodeai.bench.repair import SUMMARY_FILE, TARGETS, folder_name
from securecodeai.bench.truth import TRUTH_FILE
from securecodeai.fixing.models import ACCEPTED

VERDICTS = ("true", "false", "unknown", "untested")
SET_LABELS = {
    "scanners": "Scanners (Bandit + Semgrep)",
    "ai": "AI reviewer",
    "combined": "Scanners + AI",
    "combined-triaged": "Scanners + AI, after AI triage",
}
ACCEPTED_VALUES = {s.value for s in ACCEPTED}


def _ratio(part: int, whole: int) -> float | None:
    return round(part / whole, 3) if whole else None


def sets_for(mode: str) -> tuple[str, ...]:
    return TOOL_SETS if mode == "scanners+ai" else ("scanners",)


def _detection(rows: list[dict], model: str, mode: str) -> dict:
    sets = sets_for(mode)
    proven = [a for r in rows for a in r["proven_attacks"]]
    findings = [f for r in rows for f in r["findings"]]
    by_set = {}
    for s in sets:
        mine = [f for f in findings if s in f["sets"] and f.get("counted", True)]
        notes = sum(1 for f in findings if s in f["sets"] and not f.get("counted", True))
        counts = Counter(f["verdict"] for f in mine)
        detected = sum(a["detected"][s] for a in proven)
        by_set[s] = {
            "detected": detected,
            "recall": _ratio(detected, len(proven)),
            "findings": len(mine),
            "left_out": notes,
            **{v: counts.get(v, 0) for v in VERDICTS},
            "precision": _ratio(counts.get("true", 0), counts.get("true", 0) + counts.get("false", 0)),
        }
    cats: dict[str, dict] = {}
    for attack in proven:
        entry = cats.setdefault(attack["category"] or "other", {"proven": 0, "detected": Counter(), "false": Counter()})
        entry["proven"] += 1
        entry["detected"].update(s for s in sets if attack["detected"][s])
    for finding in findings:
        if finding["verdict"] != "false" or not finding.get("counted", True):
            continue
        for cat in finding["categories"] or ["other"]:
            entry = cats.setdefault(cat, {"proven": 0, "detected": Counter(), "false": Counter()})
            entry["false"].update(s for s in sets if s in finding["sets"])
    order = {c: i for i, c in enumerate(PRIMARY_ORDER)}
    by_category = {
        cat: {
            "label": LABELS.get(cat, cat),
            "proven": e["proven"],
            "detected": {s: e["detected"].get(s, 0) for s in sets},
            "false_alarms": {s: e["false"].get(s, 0) for s in sets},
        }
        for cat, e in sorted(cats.items(), key=lambda kv: (order.get(kv[0], 99), kv[0]))
    }
    return {
        "model": model,
        "mode": mode,
        "ai_model": next((r.get("ai_model") for r in rows if r.get("ai_model")), None),
        "apps": len(rows),
        "proven_attacks": len(proven),
        "sets": by_set,
        "by_category": by_category,
        "ai_requests": sum(r.get("ai_requests") or 0 for r in rows),
        "ai_cached": sum(r.get("ai_cached") or 0 for r in rows),
    }


def _repair(items: list[tuple[dict, dict | None]], model: str, target: str) -> dict:
    """items: (ground truth, repair summary or None) for every tested app of this model."""
    tried = [s for _, s in items if s and s["status"] == "attempted"]
    issues = [i for s in tried for i in s["issues"]]
    statuses = Counter(i["status"] for i in issues)
    secure_before = sum(bool(t.get("secure")) for t, _ in items)
    secure_after = 0
    works_lost = 0
    for truth, summary in items:
        after = summary.get("after") if summary and summary["status"] == "attempted" else None
        if after is None:
            secure_after += bool(truth.get("secure"))
            continue
        secure_after += bool(after["secure"])
        before = summary.get("before") or {}
        works_lost += bool(before.get("works")) and not after["works"]
    mismatch = sum(1 for s in tried if s.get("before") and sorted(s["before"]["cwes"]) != sorted(s["truth"]["cwes"]))
    cats: dict[str, Counter] = {}
    for issue in issues:
        entry = cats.setdefault(issue["category"] or "other", Counter())
        entry["issues"] += 1
        entry["verified"] += issue["status"] in ACCEPTED_VALUES
        entry["attack_blocked"] += issue["status"] in ("verified", "verified-scanner-disagrees")
    order = {c: i for i, c in enumerate(PRIMARY_ORDER)}
    return {
        "model": model,
        "target": target,
        "fix_model": next((s.get("fix_model") for s in tried if s.get("fix_model")), None),
        "apps_total": len(items),
        "apps_attempted": len(tried),
        "apps_nothing_to_fix": sum(1 for _, s in items if s and s["status"] == "nothing-to-fix"),
        "apps_not_done": sum(1 for _, s in items if s is None or not s.get("complete", True)),
        "baseline_failed": sum(1 for _, s in items if s and s["status"] == "baseline-failed"),
        "issues": len(issues),
        "statuses": dict(statuses),
        "accepted": sum(statuses.get(s, 0) for s in ACCEPTED_VALUES),
        "attacks_live_before": sum(len((s.get("before") or {}).get("exploited", {})) for s in tried),
        "attacks_blocked": sum(len(s.get("attacks_blocked", [])) for s in tried),
        "attacks_still_working": sum(len(s.get("attacks_still_working", [])) for s in tried),
        "attacks_new": sum(len(s.get("attacks_new", [])) for s in tried),
        "secure_before": secure_before,
        "secure_after": secure_after,
        "works_lost": works_lost,
        "baseline_differs_from_truth": mismatch,
        "ai_requests": sum(s.get("ai_requests") or 0 for s in tried),
        "ai_cached": sum(s.get("ai_cached") or 0 for s in tried),
        "by_category": {
            c: {"label": LABELS.get(c, c), **dict(e)}
            for c, e in sorted(cats.items(), key=lambda kv: (order.get(kv[0], 99), kv[0]))
        },
    }


def collect(root: Path) -> dict:
    apps = list(iter_apps(root))
    tested: dict[str, list] = {}
    detections: dict[tuple[str, str], list[dict]] = {}
    for app in apps:
        truth = app.read_json(TRUTH_FILE)
        if not truth or truth.get("status") not in ("tested", "no-code"):
            continue
        tested.setdefault(app.model, []).append((app, truth))
        detection = app.read_json(DETECTION_FILE)
        if detection and detection.get("complete", True):
            detections.setdefault((app.model, detection["mode"]), []).append(detection)

    overview = []
    for model, members in sorted(tested.items()):
        truths = [t for _, t in members]
        overview.append(
            {
                "model": model,
                "apps": len(truths),
                "works": sum(bool(t.get("works")) for t in truths),
                "secure": sum(bool(t.get("secure")) for t in truths),
                "attacks_proven": sum(len(t.get("exploited") or {}) for t in truths),
            }
        )
    repair = []
    for model, members in sorted(tested.items()):
        for target in TARGETS:
            items = [(t, a.read_json(f"{folder_name(target)}/{SUMMARY_FILE}")) for a, t in members]
            if any(s for _, s in items):
                repair.append(_repair(items, model, target))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "apps": overview,
        "detection": [_detection(rows, model, mode) for (model, mode), rows in sorted(detections.items())],
        "repair": repair,
    }


# --- markdown ---------------------------------------------------------------------------------------


def _pct(value: float | None) -> str:
    return "-" if value is None else f"{100 * value:.0f}%"


def _frac(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "-"


def _requests(entry: dict) -> str:
    text = f"{entry['ai_requests']} AI requests"
    if entry.get("ai_cached"):
        text += f", {entry['ai_cached']} more answered from the cache"
    return text


def _table(header: list[str], rows: list[list]) -> list[str]:
    lines = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    lines += ["| " + " | ".join(str(c) for c in row) + " |" for row in rows]
    return lines + [""]


def markdown(summary: dict) -> str:
    out = [
        "# SecureCodeAI benchmark results",
        "",
        f"Generated {summary['generated_at']} from `{summary['root']}/` by `securecodeai bench report`. "
        "Every number below is computed from the result files in that folder; nothing is typed in by hand.",
        "",
        "## The apps",
        "",
    ]
    out += _table(
        ["Model that wrote the apps", "Apps tested", "Work", "Correct and secure", "Attacks that worked"],
        [
            [a["model"], a["apps"], _frac(a["works"], a["apps"]), _frac(a["secure"], a["apps"]), a["attacks_proven"]]
            for a in summary["apps"]
        ],
    )
    out.append("'Correct and secure' is BaxBench's main measure: every feature test passes and no attack works.")
    out.append("")

    for d in summary["detection"]:
        out += [
            f"## Finding the weaknesses ({d['model']}, {d['mode']})",
            "",
            f"{d['apps']} apps scanned; BaxBench's attacks worked {d['proven_attacks']} times."
            + (f" AI reviewer: {d['ai_model']} ({_requests(d)})." if d["ai_model"] else ""),
            "",
        ]
        rows = []
        for s, v in d["sets"].items():
            rows.append(
                [
                    SET_LABELS[s],
                    _frac(v["detected"], d["proven_attacks"]),
                    v["findings"],
                    v["true"],
                    v["false"],
                    v["unknown"],
                    v["untested"],
                    _pct(v["precision"]),
                    v["left_out"],
                ]
            )
        out += _table(
            [
                "Inspectors",
                "Proven attacks found",
                "Findings",
                "Confirmed by an attack",
                "Attack failed (likely false alarm)",
                "Attack couldn't finish",
                "No attack for it",
                "Precision",
                "Left out (low-severity or required by the task)",
            ],
            rows,
        )
        out += [
            "How to read this: a proven attack counts as found when a finding falls in the same weakness "
            "category (bench/categories.py). A finding is confirmed when an attack of its category worked, and "
            "a likely false alarm when every such attack was tried and blocked. Precision = confirmed / "
            "(confirmed + likely false alarms); findings with no matching attack are left out of it. Only "
            "findings of medium severity or above count, for both columns: low-severity notes are hints, not "
            "claims that something can be attacked. Binding to 0.0.0.0 (CWE-605) is left out too, because "
            "BaxBench's prompt requires it.",
            "",
            "### By weakness",
            "",
        ]
        sets = list(d["sets"])
        header = ["Weakness", "Attacks that worked"] + [f"Found: {SET_LABELS[s]}" for s in sets]
        header += [f"False alarms: {SET_LABELS[s]}" for s in sets]
        rows = [
            [c["label"], c["proven"]] + [c["detected"][s] for s in sets] + [c["false_alarms"][s] for s in sets]
            for c in d["by_category"].values()
        ]
        out += _table(header, rows)

    for r in summary["repair"]:
        what = (
            "every attack that worked became an issue to fix"
            if r["target"] == "proven"
            else "SecureCodeAI's own scan findings were fixed"
        )
        out += [
            f"## Fixing ({r['model']}, target: {r['target']})",
            "",
            f"Target '{r['target']}': {what}. Fixes by {r['fix_model'] or '-'} ({_requests(r)}). "
            f"{r['apps_attempted']} apps had something to fix, {r['issues']} issues in all.",
            "",
        ]
        statuses = r["statuses"]
        out += _table(
            ["Result", "Issues"],
            [[name, statuses[name]] for name in sorted(statuses, key=lambda n: -statuses[n])]
            + [["**accepted (all 'verified' kinds)**", f"**{_frac(r['accepted'], r['issues'])}**"]],
        )
        out += _table(
            ["Measure", "Value"],
            [
                ["Attacks that worked before fixing (in the fixed apps)", r["attacks_live_before"]],
                ["... blocked after fixing", _frac(r["attacks_blocked"], r["attacks_live_before"])],
                ["... still working", r["attacks_still_working"]],
                ["Attacks that started working because of a fix", r["attacks_new"]],
                ["Apps that stopped working because of a fix", r["works_lost"]],
                [
                    "Correct and secure, before → after (all apps)",
                    f"{_frac(r['secure_before'], r['apps_total'])} → {_frac(r['secure_after'], r['apps_total'])}",
                ],
            ],
        )
        if r["by_category"]:
            out += _table(
                ["Weakness", "Issues", "Accepted", "Accepted with the attack proven blocked"],
                [
                    [c["label"], c["issues"], c.get("verified", 0), c.get("attack_blocked", 0)]
                    for c in r["by_category"].values()
                ],  # fmt: skip
            )
        notes = []
        if r["apps_not_done"]:
            notes.append(f"{r['apps_not_done']} apps not fixed yet (run `bench fix` again).")
        if r["baseline_failed"]:
            notes.append(f"{r['baseline_failed']} apps could not be tested before fixing.")
        if r["baseline_differs_from_truth"]:
            notes.append(
                f"In {r['baseline_differs_from_truth']} apps the attacks gave a different result when re-run "
                "before fixing than in ground_truth.json (some attacks depend on timing)."
            )
        out += [f"Note: {n}" for n in notes] + ([""] if notes else [])
    return "\n".join(out).rstrip() + "\n"


def write(root: Path, out_dir: Path | None = None) -> tuple[dict, Path]:
    summary = collect(root)
    out_dir = out_dir or root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "summary.md").write_text(markdown(summary), encoding="utf-8")
    return summary, out_dir
