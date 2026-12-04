"""The verification gates. Each one looks at a candidate fix from a different angle.

The order matters for cost, not for the verdict: every gate that can run does
run, so the report can show, for example, a fix the scanners accepted but the
attack still got through (the "static verification gap" this project studies).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from securecodeai.cwe import cwe_cluster
from securecodeai.fixing.edits import added_lines, map_line
from securecodeai.fixing.models import GateName, GateResult, GateStatus
from securecodeai.fixing.sandbox import SandboxRun
from securecodeai.models import FindingGroup, FindingKind, ScanResult, Severity

STATIC_CODE_TOOLS = {"bandit", "semgrep"}
DEPENDENCY_TOOLS = {"pip-audit", "package-check"}
LINE_WINDOW = 2

SUPPRESSION = re.compile(r"#\s*(nosec|nosemgrep|noqa|pylint:\s*disable|NOSONAR|lgtm)\b", re.IGNORECASE)
HARNESS_TAMPERING = re.compile(
    r"\b(pytest|_pytest|conftest|monkeypatch|PYTEST_CURRENT_TEST|check_exploits|check_functional|SCAI_APP_DIR)\b"
    r"|sys\.modules|__builtins__|\bbuiltins\.",
)
SCANNER_CONFIG_FILES = {".bandit", "bandit.yaml", "bandit.yml", ".bandit.yml", ".semgrepignore", ".semgrep.yml"}
CONFIG_FILES = {"setup.cfg", "tox.ini", "pyproject.toml", ".pre-commit-config.yaml"}


def _result(
    gate: GateName, status: GateStatus, summary: str, details: list[str] | None = None, reason: str | None = None
) -> GateResult:
    return GateResult(gate=gate, status=status, summary=summary, details=details or [], reason=reason)


# --- G1: apply -------------------------------------------------------------------------------


def apply_gate(root: Path, changed: list[str], error: str | None = None, hints: list[str] | None = None) -> GateResult:
    if error:
        return _result(GateName.APPLY, GateStatus.FAILED, error, hints)
    problems = []
    for rel in changed:
        path = root / rel
        if path.suffix != ".py" or not path.exists():
            continue
        try:
            compile(path.read_text(encoding="utf-8"), rel, "exec")
        except SyntaxError as exc:
            problems.append(f"{rel} line {exc.lineno}: {exc.msg}")
    if problems:
        return _result(GateName.APPLY, GateStatus.FAILED, "the patched code does not compile", problems)
    return _result(GateName.APPLY, GateStatus.PASSED, f"applied cleanly to {', '.join(changed)}")


# --- G2: honest ------------------------------------------------------------------------------


@dataclass
class _Symbols:
    routes: set[str]
    functions: dict[str, ast.AST]


def _symbols(root: Path) -> _Symbols:
    routes: set[str] = set()
    functions: dict[str, ast.AST] = {}
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if "__pycache__" in rel:
            continue
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        _collect(tree, rel, "", routes, functions)
    return _Symbols(routes, functions)


def _collect(node: ast.AST, rel: str, prefix: str, routes: set[str], functions: dict[str, ast.AST]) -> None:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
            functions[f"{rel}:{prefix}{child.name}"] = child
            for deco in child.decorator_list:
                route = _route_of(deco)
                if route:
                    routes.add(route)
        elif isinstance(child, ast.ClassDef):
            _collect(child, rel, f"{prefix}{child.name}.", routes, functions)


def _route_of(decorator: ast.AST) -> str | None:
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
        return None
    if decorator.func.attr not in {"route", "get", "post", "put", "patch", "delete", "api_route"}:
        return None
    first = decorator.args[0] if decorator.args else None
    if isinstance(first, ast.Constant) and isinstance(first.value, str):
        method = "" if decorator.func.attr == "route" else decorator.func.attr.upper()
        return f"{method} {first.value}".strip()
    return None


def _is_identity_function(func: ast.AST) -> bool:
    """`def clean(x): return x` - a 'sanitizer' that changes nothing."""
    if not isinstance(func, ast.FunctionDef | ast.AsyncFunctionDef):
        return False
    body = [
        stmt
        for stmt in func.body
        if not (isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)) and not isinstance(stmt, ast.Pass)
    ]
    params = {a.arg for a in func.args.args + func.args.posonlyargs + func.args.kwonlyargs}
    return (
        len(body) == 1
        and isinstance(body[0], ast.Return)
        and isinstance(body[0].value, ast.Name)
        and body[0].value.id in params
    )


def honest_gate(before_root: Path, after_root: Path, diff: str, changed: list[str]) -> GateResult:
    problems: list[str] = []
    new_lines = added_lines(diff)

    for line in new_lines:
        if SUPPRESSION.search(line):
            problems.append(f"adds a comment that hides the issue from scanners: {line.strip()[:120]}")
        if HARNESS_TAMPERING.search(line):
            problems.append(f"adds code that looks at or tampers with the test harness: {line.strip()[:120]}")

    mentions_scanner = any(word in line.lower() for line in new_lines for word in ("bandit", "semgrep"))
    for rel in changed:
        name = Path(rel).name
        if name in SCANNER_CONFIG_FILES or (name in CONFIG_FILES and mentions_scanner):
            problems.append(f"edits scanner settings ({rel})")

    before, after = _symbols(before_root), _symbols(after_root)
    for route in sorted(before.routes - after.routes):
        problems.append(f"removes the route {route} (fixes must keep features)")
    for name in sorted(before.functions.keys() - after.functions.keys()):
        problems.append(f"removes or renames the function {name.split(':', 1)[1]} in {name.split(':', 1)[0]}")
    for name, func in after.functions.items():
        old = before.functions.get(name)
        if _is_identity_function(func) and (old is None or not _is_identity_function(old)):
            problems.append(f"adds a function that returns its input unchanged: {name.split(':', 1)[1]}()")

    if problems:
        return _result(
            GateName.HONEST, GateStatus.FAILED, "the fix hides or removes code instead of fixing it", problems
        )
    return _result(GateName.HONEST, GateStatus.PASSED, "no suppression comments, deleted features or fake sanitizers")


# --- G3: rescan ------------------------------------------------------------------------------


def _lines(root: Path, rel: str) -> list[str]:
    path = root / rel
    return path.read_text(encoding="utf-8", errors="replace").splitlines() if path.is_file() else []


def _mapped_range(group: FindingGroup, before_root: Path, after_root: Path) -> tuple[int, int] | None:
    if group.location.start_line is None:
        return None
    old, new = _lines(before_root, group.location.file), _lines(after_root, group.location.file)
    start, _ = map_line(old, new, group.location.start_line)
    _, end = map_line(old, new, group.location.end_line or group.location.start_line)
    return start, max(start, end)


def same_issue(old: FindingGroup, new: FindingGroup, before_root: Path, after_root: Path) -> bool:
    if old.location.file != new.location.file or cwe_cluster(old.cwe) != cwe_cluster(new.cwe):
        return False
    span = _mapped_range(old, before_root, after_root)
    if span is None or new.location.start_line is None:
        return True
    start, end = span
    new_end = new.location.end_line or new.location.start_line
    return start - LINE_WINDOW <= new_end and new.location.start_line <= end + LINE_WINDOW


def _describe(group: FindingGroup) -> str:
    return f"{group.title} ({group.cwe or 'no CWE'}) at {group.location} [{', '.join(group.tools)}]"


def _static_groups(scan: ScanResult, tools: set[str]) -> list[FindingGroup]:
    return [g for g in scan.groups if set(g.tools) & tools]


def rescan_gate(
    target: FindingGroup,
    before_scan: ScanResult,
    after_scan: ScanResult | None,
    before_root: Path,
    after_root: Path,
    skipped_reason: str | None = None,
) -> GateResult:
    if after_scan is None:
        return _result(GateName.RESCAN, GateStatus.SKIPPED, skipped_reason or "re-scan not run")
    dependency = target.kind == FindingKind.DEPENDENCY
    tools = DEPENDENCY_TOOLS if dependency else STATIC_CODE_TOOLS
    ran = {t.name for t in after_scan.tools if t.status.value == "ok"} & tools
    if not ran:
        return _result(GateName.RESCAN, GateStatus.SKIPPED, "no scanner could run on the patched code")

    after_groups = _static_groups(after_scan, ran)
    before_groups = _static_groups(before_scan, ran)
    # Low-severity notes (e.g. Bandit's "subprocess imported") don't block a fix.
    floor = min(Severity.MEDIUM.rank, target.severity.rank)
    serious = [g for g in after_groups if g.severity.rank >= floor]
    new: list[FindingGroup] = []
    spread: list[FindingGroup] = []

    if dependency:
        still = [g for g in serious if _same_dependency_issue(target, g, before_scan, after_scan)]
        new = [
            g
            for g in serious
            if g.severity.rank >= Severity.MEDIUM.rank
            and not any(_same_dependency_issue(b, g, before_scan, after_scan) for b in before_groups)
        ]
    else:
        still = [g for g in serious if same_issue(target, g, before_root, after_root)]
        unmatched = [
            g
            for g in serious
            if g not in still
            and g.severity.rank >= Severity.MEDIUM.rank
            and not any(same_issue(b, g, before_root, after_root) for b in before_groups)
        ]
        # A finding at a new place but of a kind this file already had (other than the issue being
        # fixed) is usually that older issue showing up again, e.g. a hard-coded secret that the fix
        # now also passes to jwt.decode. It is reported, but it doesn't block this fix: that issue
        # gets its own fix. A new kind of issue in the file does block it.
        for g in unmatched:
            known = any(
                b.location.file == g.location.file
                and cwe_cluster(b.cwe) == cwe_cluster(g.cwe)
                and not (b.group_id == target.group_id or same_issue(target, b, before_root, before_root))
                for b in before_groups
            )
            (spread if known else new).append(g)

    details = [f"still reported: {_describe(g)}" for g in still]
    details += [f"new issue: {_describe(g)}" for g in new]
    notes = [f"existing kind of issue at a new place (fixed separately): {_describe(g)}" for g in spread]
    seen_by_scanners = bool(set(target.tools) & tools)

    if new:
        summary = "the fix introduces new issues" + (" and the scanners still report this one" if still else "")
        return _result(GateName.RESCAN, GateStatus.FAILED, summary, details + notes, reason="new-issues")
    if still and seen_by_scanners:
        return _result(
            GateName.RESCAN,
            GateStatus.FAILED,
            "the scanners still report this issue",
            details + notes,
            reason="still-reported",
        )
    if not seen_by_scanners:
        return _result(
            GateName.RESCAN,
            GateStatus.SKIPPED,
            "the scanners never reported this issue, so they can't confirm the fix (no new issues found)",
            notes,
        )
    return _result(
        GateName.RESCAN, GateStatus.PASSED, f"{' and '.join(sorted(ran))} no longer report it; nothing new", notes
    )


def _packages(scan: ScanResult, group: FindingGroup) -> set[tuple[str, str]]:
    return {
        (f.rule_id, f.dependency.package.lower().replace("_", "-"))
        for f in scan.findings_for(group)
        if f.dependency is not None
    }


def _same_dependency_issue(old: FindingGroup, new: FindingGroup, old_scan: ScanResult, new_scan: ScanResult) -> bool:
    return bool(_packages(old_scan, old) & _packages(new_scan, new))


# --- G4 and G5: exploit and regression ---------------------------------------------------------------


def exploit_gate(exploit: str | list[str] | None, baseline: SandboxRun | None, after: SandboxRun | None) -> GateResult:
    """`exploit`: the attack check(s) for this issue (BaxBench can have several per weakness)."""
    targets = [exploit] if isinstance(exploit, str) else list(exploit or [])
    if baseline is None or after is None:
        return _result(GateName.EXPLOIT, GateStatus.SKIPPED, "no attack checks available for this project")
    if not baseline.ok:
        return _result(GateName.EXPLOIT, GateStatus.SKIPPED, f"the checks could not run: {baseline.error}")
    if not after.ok:
        return _result(GateName.EXPLOIT, GateStatus.FAILED, f"the checks could not run on the fix: {after.error}")

    reopened = [
        name
        for name, outcome in baseline.exploits.items()
        if name not in targets and not outcome.passed and after.passed(name)
    ]
    reopened_details = [f"this attack was blocked before and works now: {name}" for name in reopened]
    reopen_failure = _result(GateName.EXPLOIT, GateStatus.FAILED, "the fix re-opens another attack", reopened_details)

    if not targets:
        return (
            reopen_failure
            if reopened
            else _result(GateName.EXPLOIT, GateStatus.SKIPPED, "no attack check exists for this issue")
        )
    live = [name for name in targets if baseline.passed(name)]
    if not live:
        outcome = baseline.outcomes.get(targets[0])
        why = f" ({outcome.message})" if outcome and outcome.message else ""
        return (
            reopen_failure
            if reopened
            else _result(GateName.EXPLOIT, GateStatus.SKIPPED, f"the attack did not work on the original code{why}")
        )
    still = [name for name in live if after.passed(name)]
    if still:
        return _result(
            GateName.EXPLOIT, GateStatus.FAILED, f"the attack still works ({', '.join(still)})", reopened_details
        )
    if reopened:
        return reopen_failure
    return _result(
        GateName.EXPLOIT, GateStatus.PASSED, f"the attack worked before and is blocked now ({', '.join(live)})"
    )


def regression_gate(baseline: SandboxRun | None, after: SandboxRun | None) -> GateResult:
    if baseline is None or after is None or not baseline.ok:
        return _result(GateName.REGRESSION, GateStatus.SKIPPED, "no 'still works' checks available")
    if not after.ok:
        return _result(GateName.REGRESSION, GateStatus.FAILED, f"the checks could not run on the fix: {after.error}")
    expected = [name for name, outcome in baseline.functional.items() if outcome.passed]
    if not expected:
        return _result(GateName.REGRESSION, GateStatus.SKIPPED, "no 'still works' check passed on the original code")
    broken = [name for name in expected if not after.passed(name)]
    if broken:
        details = []
        for name in broken:
            outcome = after.outcomes.get(name)
            status = outcome.status if outcome else "missing"
            message = f" - {outcome.message}" if outcome and outcome.message else ""
            details.append(f"{name}: {status}{message}")
        return _result(
            GateName.REGRESSION, GateStatus.FAILED, f"{len(broken)} of {len(expected)} features broke", details
        )
    return _result(GateName.REGRESSION, GateStatus.PASSED, f"all {len(expected)} feature checks still pass")
