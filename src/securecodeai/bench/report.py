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
from securecodeai.bench.repair import REPORT_FILE, SUMMARY_FILE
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


GATE_ORDER = ("apply", "honest", "rescan", "exploit", "regression")
FAILED_CHECK_LABELS = {
    "apply": "the edit could not be applied (or didn't compile)",
    "honest": "it cheated (suppression comment, deleted feature, fake check)",
    "rescan": "the scanners found a new problem",
    "exploit": "the attack still worked",
    "regression": "a feature that worked broke",
    "ai-error": "the AI gave no usable answer",
    "unverified": "nothing could confirm it",
}


def _gate(attempt: dict, name: str) -> str | None:
    return next((g["status"] for g in attempt.get("gates", []) if g["gate"] == name), None)


def attempt_stats(reports: list[dict]) -> dict:
    """How the AI's fixes held up, attempt by attempt (from repair-*/report.json).

    * claimed fixed: the AI said its fix removes the weakness
    * static checks only: the fix applied, compiled, didn't cheat and the scanners found
      nothing new. A pipeline that trusts the AI plus static checks would accept these.
    * all checks: also the attack is blocked and every feature still works
    """
    issues = [i for r in reports for i in r.get("issues", [])]
    attempts = [a for i in issues for a in i.get("attempts", [])]
    answered = [a for a in attempts if a.get("claimed_fixed") is not None]
    accepted = [a for a in attempts if a["status"] in ACCEPTED_VALUES]
    claimed = [a for a in answered if a["claimed_fixed"]]
    static_ok = [
        a
        for a in answered
        if _gate(a, "apply") == "passed" and _gate(a, "honest") == "passed" and _gate(a, "rescan") != "failed"
    ]
    static_wrong = [a for a in static_ok if "failed" in (_gate(a, "exploit"), _gate(a, "regression"))]
    failed_checks: Counter = Counter()
    for a in attempts:
        if a["status"] in ACCEPTED_VALUES:
            continue
        if a.get("claimed_fixed") is None:
            failed_checks["ai-error"] += 1
            continue
        failed = [g for g in GATE_ORDER if _gate(a, g) == "failed"]
        failed_checks.update(failed or ["unverified"])
    accepted_on: Counter = Counter()
    for issue in issues:
        for a in issue.get("attempts", []):
            if a["status"] in ACCEPTED_VALUES:
                accepted_on[str(a["number"])] += 1
    return {
        "attempts": len(attempts),
        "answered": len(answered),
        "claimed_fixed": len(claimed),
        "false_claims": sum(1 for a in claimed if a["status"] not in ACCEPTED_VALUES),
        "accepted": len(accepted),
        "static_ok": len(static_ok),
        "static_ok_but_wrong": len(static_wrong),
        "scanner_confirmed": sum(1 for a in accepted if _gate(a, "rescan") == "passed"),
        "failed_checks": {k: failed_checks[k] for k in [*GATE_ORDER, "unverified", "ai-error"] if failed_checks[k]},
        "accepted_on_attempt": dict(sorted(accepted_on.items())),
        "ai_outages": sum(i.get("ai_outages", 0) for i in issues),
    }


def _repair(
    items: list[tuple[dict, dict | None]],
    model: str,
    target: str,
    variant: str = "original",
    reports: list[dict] | None = None,
) -> dict:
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
    settings = next((s.get("settings") for s in tried if s.get("settings")), None)
    return {
        "model": model,
        "target": target,
        "variant": variant,
        "settings": settings or {"attempts": next((s.get("attempts_per_issue") for s in tried), None)},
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
        "attempt_stats": attempt_stats(reports or []),
    }


def collect(root: Path, samples: list[int] | None = None) -> dict:
    apps = [a for a in iter_apps(root) if not samples or a.meta.get("sample") in samples]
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
        folders = sorted({d.name for a, _ in members for d in a.folder.glob("repair-*") if d.is_dir()})
        for folder in sorted(folders, key=lambda f: (f != "repair-proven", f)):
            items = [(t, a.read_json(f"{folder}/{SUMMARY_FILE}")) for a, t in members]
            found = [s for _, s in items if s]
            if not found:
                continue
            target = found[0].get("target") or folder.split("-")[1]
            variant = found[0].get("variant") or "original"
            reports = [
                a.read_json(f"{folder}/{REPORT_FILE}") or {}
                for (a, _), (_, s) in zip(members, items, strict=True)
                if s and s["status"] == "attempted"
            ]
            repair.append(_repair(items, model, target, variant, reports))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": str(root),
        "samples": samples or "all",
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
        f"Generated {summary['generated_at']} from `{summary['root']}/`"
        + (
            f" (samples {', '.join(map(str, summary['samples']))} only)"
            if isinstance(summary.get("samples"), list)
            else ""
        )
        + " by `securecodeai bench report`. "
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
        settings = r.get("settings") or {}
        described = ", ".join(
            part
            for part in (
                f"{settings['attempts']} tries per issue" if settings.get("attempts") else "",
                "attack evidence shown to the AI" if settings.get("evidence") else "",
                "AI outages waited out" if settings.get("outage_retries") else "",
            )
            if part
        )
        out += [
            f"## Fixing ({r['model']}, target: {r['target']}, settings: {r.get('variant', 'original')})",
            "",
            f"Target '{r['target']}': {what}. Settings: {described or '-'}. Fixes by {r['fix_model'] or '-'} "
            f"({_requests(r)}). {r['apps_attempted']} apps had something to fix, {r['issues']} issues in all.",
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
        stats = r.get("attempt_stats") or {}
        if stats.get("attempts"):
            out += [
                "### How the AI's fixes held up",
                "",
                "Counted per attempt (one AI answer each). 'Static checks' means: the edit applied, the code "
                "compiles, it doesn't cheat, and the scanners found nothing new. A tool that trusted the AI and "
                "checked only that would have accepted every fix in that row.",
                "",
            ]
            out += _table(
                ["Attempts", "Value"],
                [
                    ["Attempts (AI answers + AI errors)", stats["attempts"]],
                    ["The AI said its fix works", _frac(stats["claimed_fixed"], stats["answered"])],
                    ["... and it really did (passed every check)", _frac(stats["accepted"], stats["answered"])],
                    ["... but it didn't (false claims)", _frac(stats["false_claims"], stats["claimed_fixed"])],
                    ["Passed the static checks", stats["static_ok"]],
                    [
                        "... but the attack or a feature test rejected it",
                        _frac(stats["static_ok_but_wrong"], stats["static_ok"]),
                    ],
                    [
                        "Accepted fixes the scanners alone could have confirmed",
                        _frac(stats["scanner_confirmed"], stats["accepted"]),
                    ],
                ],  # fmt: skip
            )
            if stats.get("failed_checks"):
                out += _table(
                    ["Why attempts failed (an attempt can fail more than one check)", "Attempts"],
                    [[FAILED_CHECK_LABELS.get(k, k), v] for k, v in stats["failed_checks"].items()],
                )
            if stats.get("accepted_on_attempt"):
                tries = ", ".join(f"try {k}: {v}" for k, v in stats["accepted_on_attempt"].items())
                out += [f"Accepted fixes by try: {tries}."]
            if stats.get("ai_outages"):
                out += [f"The AI was briefly unavailable {stats['ai_outages']} times; those tries were repeated."]
            out += [""]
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


def write(root: Path, out_dir: Path | None = None, samples: list[int] | None = None) -> tuple[dict, Path]:
    summary = collect(root, samples)
    out_dir = out_dir or root / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    (out_dir / "summary.md").write_text(markdown(summary), encoding="utf-8")
    return summary, out_dir
