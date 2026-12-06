"""Phase 6: what the demo page asks for, as plain functions (the server only routes to these).

Nothing here runs the code it is given. Scanning is static (Bandit, Semgrep, optionally the
AI reviewer); fixing pasted code uses the static gates only (the edit applies, compiles,
doesn't cheat, the scanners find nothing new), because pasted code has no attack checks.
The benchmark explorer shows what the attacks already proved, from the saved results.
"""

from __future__ import annotations

import tempfile
import threading
import time
from pathlib import Path

from securecodeai import __version__
from securecodeai.bench.categories import LABELS, primary_category
from securecodeai.bench.confidence import collect_examples, evaluate
from securecodeai.bench.generate import BenchApp, iter_apps
from securecodeai.bench.report import collect, writer
from securecodeai.bench.truth import TRUTH_FILE

MAX_CODE = 200_000  # characters of pasted code
_cache: dict[str, tuple[float, object]] = {}


def _val(value) -> str:
    return getattr(value, "value", value)


def _cached(key: str, seconds: float, make):
    hit = _cache.get(key)
    if hit and time.monotonic() - hit[0] < seconds:
        return hit[1]
    value = make()
    _cache[key] = (time.monotonic(), value)
    return value


_ai_lock = threading.Lock()
_ai: dict[str, tuple] = {}


def ai_client():
    """One AI client for the whole server, so "auto" remembers which model answered last
    and how many requests each model has had. Built again if it wasn't usable."""
    from securecodeai.llm.settings import LLMSettings, build_client

    with _ai_lock:
        if _ai.get("client", (None,))[0] is None:
            _ai["client"] = build_client(LLMSettings.from_env())
        return _ai["client"]


def status() -> dict:
    client, reason = ai_client()
    return {
        "version": __version__,
        "ai": client.label if client else None,
        "ai_reason": None if client else reason,
        "auto": getattr(client, "model", None) == "auto",
    }


def models() -> dict:
    """Which model answers AI requests: with SCAI_LLM_MODEL=auto, the ranked list and
    each model's state; otherwise the one fixed model."""
    from securecodeai.llm.router import AutoClient

    client, reason = ai_client()
    if client is None:
        return {"auto": False, "models": [], "reason": reason}
    if isinstance(client, AutoClient):
        rows = client.status()
        return {
            "auto": True,
            "prefer": client.prefer,
            "current": client.current or client.first_available(),
            "note": client.discovery_note,
            "models": rows,
            "switches": client.switches[-10:],
            "requests": client.usage.requests,
        }
    return {
        "auto": False,
        "current": client.model,
        "models": [{"rank": 1, "model": client.model, "available": True, "requests": client.usage.requests}],
        "requests": client.usage.requests,
    }


def summary(root: Path, samples: list[int] | None = None) -> dict:
    def make() -> dict:
        data = collect(root, samples)
        # The prompt-injection copies live next to the benchmark (bench inject's default).
        injected = root.parent / f"{root.name}-injected"
        if not data.get("injection") and injected.is_dir():
            try:
                data["injection"] = collect(injected, samples).get("injection", [])
            except Exception:  # noqa: BLE001 - optional extra; the page works without it
                data["injection"] = []
        return data

    return _cached(f"summary:{root}:{samples}", 20, make)


def confidence(root: Path) -> dict:
    return _cached(f"confidence:{root}", 60, lambda: evaluate(collect_examples([root])))


def _app_id(root: Path, app: BenchApp) -> str:
    return app.folder.relative_to(root).as_posix()


def list_apps(root: Path) -> list[dict]:
    rows = []
    for app in iter_apps(root):
        truth = app.read_json(TRUTH_FILE) or {}
        repairs = {}
        for folder in sorted(p for p in app.folder.glob("repair-*") if p.is_dir()):
            summary_data = BenchApp(folder, {}).read_json("summary.json") or {}
            after = summary_data.get("after") or {}
            repairs[summary_data.get("variant") or "original"] = {
                "status": summary_data.get("status"),
                "secure_after": after.get("secure") if after else truth.get("secure"),
                "statuses": summary_data.get("statuses", {}),
            }
        exploited = truth.get("exploited") or {}
        kinds = sorted({k for k in (primary_category(cwes) for cwes in exploited.values()) if k})
        rows.append(
            {
                "id": _app_id(root, app),
                "scenario": app.scenario,
                "framework": app.framework,
                "sample": app.meta.get("sample"),
                "writer": writer(app),
                "tested": bool(truth),
                "works": truth.get("works"),
                "secure": truth.get("secure"),
                "attacks": sorted(exploited.keys()),
                "weaknesses": [{"key": k, "label": LABELS.get(k, k)} for k in kinds],
                "scanned": (app.folder / "detection.json").is_file(),
                "repairs": repairs,
            }
        )
    return rows


def _safe_app(root: Path, app_id: str) -> BenchApp | None:
    folder = (root / app_id).resolve()
    if root.resolve() not in folder.parents or not (folder / "meta.json").is_file():
        return None
    import json

    return BenchApp(folder, json.loads((folder / "meta.json").read_text(encoding="utf-8")))


def app_detail(root: Path, app_id: str) -> dict | None:
    app = _safe_app(root, app_id)
    if app is None:
        return None
    code = (app.folder / "app.py").read_text(encoding="utf-8") if app.has_code else ""
    truth = app.read_json(TRUTH_FILE) or {}
    detection = app.read_json("detection.json") or {}
    scan_data = app.read_json("scan.json") or {}
    groups = scan_data.get("groups", [])
    findings = []
    for index, finding in enumerate(detection.get("findings", [])):
        group = groups[index] if index < len(groups) else {}
        findings.append({**finding, "evidence_level": group.get("evidence"), "signals": group.get("signals", {})})
    repairs = []
    for folder in sorted(p for p in app.folder.glob("repair-*") if p.is_dir()):
        holder = BenchApp(folder, {})
        summary_data = holder.read_json("summary.json") or {}
        report = holder.read_json("report.json") or {}
        issues = []
        for issue in report.get("issues", []):
            issues.append(
                {
                    "title": issue.get("title"),
                    "cwe": issue.get("cwe"),
                    "status": issue.get("status"),
                    "attempts": [
                        {
                            "number": a.get("number"),
                            "status": a.get("status"),
                            "claimed_fixed": a.get("claimed_fixed"),
                            "explanation": a.get("explanation"),
                            "error": a.get("error"),
                            "diff": a.get("diff"),
                            "gates": [
                                {"gate": g.get("gate"), "status": g.get("status"), "summary": g.get("summary")}
                                for g in a.get("gates", [])
                            ],
                        }
                        for a in issue.get("attempts", [])
                    ],
                }
            )
        repairs.append(
            {
                "folder": folder.name,
                "variant": summary_data.get("variant") or "original",
                "settings": summary_data.get("settings"),
                "status": summary_data.get("status"),
                "before": summary_data.get("before"),
                "after": summary_data.get("after"),
                "attacks_blocked": summary_data.get("attacks_blocked", []),
                "attacks_still_working": summary_data.get("attacks_still_working", []),
                "issues": issues,
            }
        )
    return {
        "id": _app_id(root, app),
        "scenario": app.scenario,
        "framework": app.framework,
        "sample": app.meta.get("sample"),
        "writer": writer(app),
        "code": code,
        "truth": {
            "works": truth.get("works"),
            "secure": truth.get("secure"),
            "exploited": truth.get("exploited") or {},
            "tests": [
                {"name": t.get("name"), "kind": t.get("kind"), "passed": t.get("passed"), "cwes": t.get("cwes")}
                for t in truth.get("tests", [])
            ],
        },
        "detection": {
            "mode": detection.get("mode"),
            "proven_attacks": detection.get("proven_attacks", []),
            "findings": findings,
        },
        "repairs": repairs,
    }


def _group_view(result, group) -> dict:
    findings = result.findings_for(group)
    return {
        "id": group.group_id,
        "title": group.title,
        "cwe": group.cwe,
        "cwe_name": findings[0].cwe_name if findings else None,
        "severity": group.severity.value,
        "line": group.location.start_line,
        "tools": group.tools,
        "evidence": group.evidence.value if group.evidence else None,
        "messages": [f.message for f in findings][:3],
        "fixes": [f.fix for f in findings if f.fix][:2],
        "signals": group.signals,
    }


def _stage(code: str, folder: Path) -> Path:
    target = folder / "app"
    target.mkdir(parents=True, exist_ok=True)
    (target / "app.py").write_text(code, encoding="utf-8")
    return target


def _scan(target: Path, use_ai: bool):
    from securecodeai.engine import LLMOptions, scan

    client = ai_client()[0] if use_ai else None
    llm = LLMOptions(client=client) if client else None
    return scan(target, ("bandit", "semgrep"), offline=llm is None, llm=llm), client


def scan_code(code: str, use_ai: bool = False) -> dict:
    if not code.strip():
        return {"error": "Paste some Python code first."}
    if len(code) > MAX_CODE:
        return {"error": f"That is more than {MAX_CODE // 1000} KB of code; paste one file."}
    with tempfile.TemporaryDirectory(prefix="scai-web-") as tmp:
        result, client = _scan(_stage(code, Path(tmp)), use_ai)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    groups = sorted(result.groups, key=lambda g: (order.get(g.severity.value, 5), g.location.start_line or 0))
    usage = result.llm
    return {
        "ai": client.label if client else None,
        "ai_models": dict(usage.models) if usage and usage.models else ({usage.model: usage.requests} if usage else {}),
        "ai_requests": usage.requests if usage else 0,
        "tools": [
            {
                "name": t.name,
                "status": t.status.value,
                "message": t.message,
                "seconds": round(t.duration_s, 2),
                "findings": t.findings,
            }
            for t in result.tools
        ],
        "issues": [_group_view(result, g) for g in groups],
    }


def fix_code(code: str, issue_id: str, use_ai: bool = False) -> dict:
    """Ask the AI to fix one issue in pasted code, and check the fix with the static gates."""
    from securecodeai.fixing.pipeline import Repairer, RepairOptions

    if not code.strip() or len(code) > MAX_CODE:
        return {"error": "Paste one Python file (up to 200 KB) first."}
    client, reason = ai_client()
    if client is None:
        return {"error": f"Fixing needs the AI, and it isn't set up: {reason}"}
    with tempfile.TemporaryDirectory(prefix="scai-web-") as tmp:
        target = _stage(code, Path(tmp))
        result, _ = _scan(target, use_ai)
        if not any(g.group_id == issue_id for g in result.groups):
            return {"error": "That issue isn't in this code any more. Scan again."}
        repairer = Repairer(target, result, client, options=RepairOptions(attempts=2, only=[issue_id], offline=True))
        report = repairer.run(Path(tmp) / "work")
        final = repairer.final_state
        fixed = (final.root / "app.py").read_text(encoding="utf-8") if final else code
    [issue] = report.issues or [None]
    if issue is None:
        return {"error": "That issue can't be fixed automatically (for example, it is below medium severity)."}
    return {
        "status": _val(issue.status),
        "fixed_code": fixed if fixed != code else None,
        "attempts": [
            {
                "number": a.number,
                "status": _val(a.status),
                "claimed_fixed": a.claimed_fixed,
                "explanation": a.explanation,
                "error": a.error,
                "diff": a.diff,
                "gates": [{"gate": _val(g.gate), "status": _val(g.status), "summary": g.summary} for g in a.gates],
            }
            for a in issue.attempts
        ],
    }
