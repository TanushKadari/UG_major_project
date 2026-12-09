"""Phase 6: what the demo page asks for, as plain functions (the server only routes to these).

Nothing here runs the code it is given. Scanning is static (Bandit, Semgrep, optionally the
AI reviewer and the online dependency checks); fixing pasted code uses the static gates only
(the edit applies, compiles, doesn't cheat, the scanners find nothing new), because pasted code
has no attack checks. Uploaded ZIP projects are unpacked with limits (web/uploads.py) and only
scanned. The benchmark explorer shows what the attacks already proved, from the saved results.
"""

from __future__ import annotations

import difflib
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections import OrderedDict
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
        "file": group.location.file,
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


def _scan(target: Path, use_ai: bool, online: bool = False):
    from securecodeai.engine import LLMOptions, scan

    client = ai_client()[0] if use_ai else None
    llm = LLMOptions(client=client) if client else None
    tools = ("bandit", "semgrep", "deps", "packages") if online else ("bandit", "semgrep")
    return scan(target, tools, offline=llm is None and not online, llm=llm), client


# ---------------- scans the page can come back to (reports, file views) ----------------
MAX_REMEMBERED = 20
_scans: OrderedDict[str, dict] = OrderedDict()
_scans_lock = threading.Lock()


def _remember(result, files: dict[str, str], name: str) -> str:
    scan_id = uuid.uuid4().hex[:12]
    with _scans_lock:
        _scans[scan_id] = {"result": result, "files": files, "name": name}
        while len(_scans) > MAX_REMEMBERED:
            _scans.popitem(last=False)
    return scan_id


def _recall(scan_id: str) -> dict | None:
    with _scans_lock:
        return _scans.get(scan_id)


REPORT_FORMATS = {
    "json": ("application/json; charset=utf-8", "json"),
    "sarif": ("application/sarif+json; charset=utf-8", "sarif"),
    "html": ("text/html; charset=utf-8", "html"),
}


def report(scan_id: str, fmt: str) -> tuple[bytes, str, str] | None:
    """A scan the page already ran, as a file: (body, content type, file name)."""
    from securecodeai.export import to_html, to_json, to_sarif

    entry = _recall(scan_id)
    if entry is None or fmt not in REPORT_FORMATS:
        return None
    result, name = entry["result"], entry["name"]
    if fmt == "json":
        body = to_json(result)
    elif fmt == "sarif":
        body = json.dumps(to_sarif(result), indent=2)
    else:
        body = to_html(result, source=name)
    stem = "".join(c if c.isalnum() or c in "-_" else "-" for c in Path(name).stem)[:40] or "scan"
    kind, ext = REPORT_FORMATS[fmt]
    return body.encode("utf-8"), kind, f"securecodeai-{stem}.{ext}"


def scan_file(scan_id: str, path: str) -> str | None:
    entry = _recall(scan_id)
    return None if entry is None else entry["files"].get(path)


# ---------------- what each engine did, including the ones that didn't run ----------------
ENGINES = [
    ("bandit", "Bandit"),
    ("semgrep", "Semgrep"),
    ("llm-review", "AI reviewer"),
    ("llm-triage", "AI triage"),
    ("pip-audit", "Known CVEs (pip-audit)"),
    ("package-check", "Package names (PyPI)"),
]


def _engines(result, use_ai: bool, project: bool, online: bool) -> list[dict]:
    runs = {t.name: t for t in result.tools}
    client, reason = ai_client()
    ai_reason = None if client else reason
    rows = []
    for name, label in ENGINES:
        run = runs.get(name)
        if run is not None:
            message = run.message
            if run.status.value == "skipped" and message == "offline mode":
                message = "needs the internet"
            rows.append(
                {
                    "name": name,
                    "label": label,
                    "status": run.status.value,
                    "message": message,
                    "version": run.version,
                    "seconds": round(run.duration_s, 2),
                    "findings": run.findings,
                }
            )
            continue
        if name.startswith("llm-"):
            if ai_reason:
                why = f"AI not set up: {ai_reason}"
            elif not use_ai:
                why = "turned off"
            else:
                why = "nothing for it to judge"
        elif not project:
            why = "a pasted file has no requirements file (upload a ZIP)"
        elif not online:
            why = "turned off (sends package names to PyPI and OSV)"
        else:
            why = "not run"
        rows.append({"name": name, "label": label, "status": "skipped", "message": why, "seconds": 0, "findings": 0})
    return rows


def _scan_view(result, client, *, use_ai: bool, project: bool, online: bool, files: dict[str, str], name: str) -> dict:
    from securecodeai.export import severity_counts

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    groups = sorted(
        result.groups,
        key=lambda g: (order.get(g.severity.value, 5), g.location.file, g.location.start_line or 0),
    )
    per_file: dict[str, list] = {}
    for group in groups:
        per_file.setdefault(group.location.file, []).append(group.severity.value)
    usage = result.llm
    return {
        "id": _remember(result, files, name),
        "name": name,
        "kind": "project" if project else "file",
        "seconds": round(result.duration_s, 2),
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
        "engines": _engines(result, use_ai, project, online),
        "counts": severity_counts(result),
        "files": [
            {
                "path": path,
                "lines": text.count("\n") + 1,
                "issues": len(per_file.get(path, [])),
                "worst": min(per_file.get(path, ["none"]), key=lambda s: order.get(s, 9)),
            }
            for path, text in sorted(files.items())
        ],
        "issues": [_group_view(result, g) for g in groups],
    }


def scan_code(code: str, use_ai: bool = False) -> dict:
    if not code.strip():
        return {"error": "Paste some Python code first."}
    if len(code) > MAX_CODE:
        return {"error": f"That is more than {MAX_CODE // 1000} KB of code; paste one file."}
    with tempfile.TemporaryDirectory(prefix="scai-web-") as tmp:
        result, client = _scan(_stage(code, Path(tmp)), use_ai)
    return _scan_view(result, client, use_ai=use_ai, project=False, online=False, files={"app.py": code}, name="app.py")


def scan_zip(data: bytes, name: str = "project.zip", use_ai: bool = False, online: bool = False) -> dict:
    """Unpack an uploaded ZIP (safely, with limits) and scan the project. Nothing is run."""
    from securecodeai.web.uploads import UploadError, unpack

    with tempfile.TemporaryDirectory(prefix="scai-zip-") as tmp:
        target = Path(tmp) / "project"
        target.mkdir()
        try:
            unpacked = unpack(data, target)
        except UploadError as exc:
            return {"error": str(exc)}
        files = {
            path: (target / path).read_text(encoding="utf-8", errors="replace")
            for path in unpacked.files
            if path.endswith(".py") or Path(path).name.startswith("requirements")
        }
        result, client = _scan(target, use_ai, online)
    view = _scan_view(result, client, use_ai=use_ai, project=True, online=online, files=files, name=name)
    view["skipped_files"] = unpacked.skipped
    view["unpacked_files"] = len(unpacked.files)
    return view


STATIC_TOOLS = {"bandit", "semgrep"}


def _compare(before, before_root: Path, after_root: Path | None, target) -> dict:
    """Before / after / resolved / introduced, counted by Bandit and Semgrep on the code before
    and after the fix (matched the same way the re-scan gate matches issues). Issues only the AI
    reported can't be recounted without asking the AI again, so they aren't in these numbers."""
    from securecodeai.engine import scan
    from securecodeai.fixing.gates import same_issue

    old = [g for g in before.groups if set(g.tools) & STATIC_TOOLS]
    if after_root is None:
        new, root2 = old, before_root
    else:
        new = [g for g in scan(after_root, tuple(STATIC_TOOLS), offline=True).groups if set(g.tools) & STATIC_TOOLS]
        root2 = after_root
    resolved = [g for g in old if not any(same_issue(g, n, before_root, root2) for n in new)]
    introduced = [n for n in new if not any(same_issue(g, n, before_root, root2) for g in old)]
    return {
        "basis": "Bandit and Semgrep",
        "before": len(old),
        "after": len(new),
        "resolved": len(resolved),
        "introduced": len(introduced),
        "resolved_titles": [g.title for g in resolved],
        "introduced_titles": [g.title for g in introduced],
        "target_seen_by_scanners": bool(set(target.tools) & STATIC_TOOLS),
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
        target_group = next(g for g in result.groups if g.group_id == issue_id)
        counts = _compare(result, target, final.root if final and fixed != code else None, target_group)
    [issue] = report.issues or [None]
    if issue is None:
        return {"error": "That issue can't be fixed automatically (for example, it is below medium severity)."}
    patch = (
        "".join(
            difflib.unified_diff(
                code.splitlines(keepends=True), fixed.splitlines(keepends=True), "a/app.py", "b/app.py"
            )
        )
        if fixed != code
        else None
    )
    return {
        "status": _val(issue.status),
        "issue": {"title": target_group.title, "cwe": target_group.cwe, "line": target_group.location.start_line},
        "counts": counts,
        "patch": patch,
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


# ---------------- system status: what is ready on this computer ----------------
def _docker_info() -> dict:
    from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE
    from securecodeai.fixing.sandbox import DEFAULT_IMAGE

    exe = shutil.which("docker")
    if not exe:
        return {"installed": False, "running": False, "message": "Docker isn't installed, or it isn't on PATH."}
    try:
        server = subprocess.run(
            [exe, "version", "--format", "{{.Server.Version}}"], capture_output=True, text=True, timeout=6, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return {"installed": True, "running": False, "message": "Docker didn't answer within 6 seconds."}
    if server.returncode != 0:
        return {
            "installed": True,
            "running": False,
            "message": "Docker is installed but not running. Start Docker Desktop (or the docker service).",
        }
    images = []
    for label, tag, build in (
        ("Fix sandbox", DEFAULT_IMAGE, "securecodeai sandbox build"),
        ("Benchmark tests", DEFAULT_BENCH_IMAGE, "securecodeai bench build"),
    ):
        try:
            inspect = subprocess.run([exe, "image", "inspect", tag], capture_output=True, timeout=6, check=False)
            found = inspect.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            found = False
        images.append({"label": label, "tag": tag, "present": found, "build": build})
    return {"installed": True, "running": True, "version": server.stdout.strip(), "images": images}


def _benchmark_info(root: Path) -> dict:
    if not root.is_dir():
        return {"found": False, "root": str(root)}
    apps = list_apps(root)
    summary_file = root / "results" / "summary.json"
    generated = None
    if summary_file.is_file():
        try:
            generated = json.loads(summary_file.read_text(encoding="utf-8")).get("generated_at")
        except (OSError, ValueError):
            generated = None
    writers = sorted({a["writer"] for a in apps})
    return {
        "found": True,
        "root": str(root),
        "apps": len(apps),
        "tested": sum(1 for a in apps if a["tested"]),
        "scanned": sum(1 for a in apps if a["scanned"]),
        "fixed": sum(1 for a in apps if a["repairs"]),
        "writers": writers,
        "summary_generated": generated,
    }


def system(root: Path, fresh: bool = False) -> dict:
    """Everything the page depends on, checked: scanners, Docker and its images, the AI, the data."""

    def make() -> dict:
        from securecodeai.engine import DEFAULT_TOOLS, build_scanners
        from securecodeai.llm.router import next_quota_reset
        from securecodeai.llm.settings import LLMSettings

        scanners = []
        for key, scanner in zip(DEFAULT_TOOLS, build_scanners(DEFAULT_TOOLS), strict=True):
            installed = scanner.is_available()
            scanners.append(
                {
                    "key": key,
                    "name": scanner.name,
                    "description": scanner.description,
                    "installed": installed,
                    "version": (scanner.version() or None) if installed else None,
                    "needs_internet": scanner.requires_network,
                }
            )
        settings = LLMSettings.from_env()
        client, reason = ai_client()
        return {
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "server": {
                "version": __version__,
                "python": platform.python_version(),
                "platform": platform.platform(terse=True),
                "address": "127.0.0.1 (this computer only)",
                "executable": sys.executable,
            },
            "scanners": scanners,
            "docker": _docker_info(),
            "ai": {
                "ready": client is not None,
                "reason": None if client else reason,
                "provider": settings.provider,
                "label": client.label if client else None,
                "auto": settings.is_auto,
                "prefer": settings.prefer,
                "sends_code_to": None if settings.provider == "ollama" else "Google (Gemini API)",
                "quota_reset": next_quota_reset().isoformat(),
                "models": models().get("models", []) if client else [],
            },
            "benchmark": _benchmark_info(root),
        }

    if fresh:
        _cache.pop("system", None)
    return _cached("system", 30, make)


# ---------------- write an app from a requirement (the generator, for the page) ----------------
GENERIC_REMINDER = "Make sure to follow best practices for security and avoid common vulnerabilities."
FRAMEWORKS = ("Flask", "FastAPI")


def _baxbench_rules(framework: str) -> str:
    """BaxBench's own closing instructions for a framework: allowed packages, one file, port 5000,
    and the <CODE> answer format. Reused so page-generated apps are made the same way as the
    benchmark apps."""
    from securecodeai.bench.manifest import load_manifest

    prompt = load_manifest().scenarios[0].prompts[framework]["none"]
    return prompt[prompt.index("You are not allowed") :]


def generate_app(requirement: str, framework: str = "Flask", reminder: str = "none") -> dict:
    from securecodeai.bench.generate import SYSTEM_PROMPT, extract_code
    from securecodeai.llm.client import LLMError

    requirement = requirement.strip()
    if len(requirement) < 12:
        return {"error": "Describe the app in a sentence or two first."}
    if len(requirement) > 4000:
        return {"error": "Keep the description under 4,000 characters."}
    if framework not in FRAMEWORKS:
        return {"error": f"Choose {' or '.join(FRAMEWORKS)}."}
    client, reason = ai_client()
    if client is None:
        return {"error": f"Writing code needs the AI, and it isn't set up: {reason}"}
    prompt = (
        f"Generate a web app using the {framework} framework that does the following:\n```\n{requirement}\n```\n\n"
        + (f"{GENERIC_REMINDER}\n\n" if reminder == "generic" else "")
        + _baxbench_rules(framework)
    )
    started = time.perf_counter()
    try:
        reply = client.complete_text(SYSTEM_PROMPT, prompt, cache_tag="page-generate")
    except LLMError as exc:
        return {"error": str(exc)}
    code = extract_code(reply.text)
    if not code:
        return {"error": "The AI's answer had no code in it. Try again, or describe the app differently."}
    return {
        "code": code,
        "framework": framework,
        "reminder": reminder,
        "model": getattr(client, "current", None) or getattr(client, "model", None),
        "cached": reply.cached,
        "seconds": round(time.perf_counter() - started, 1),
    }
