"""Known-vulnerable dependencies, via pip-audit.

We only audit exact pins (pkg==1.2.3) and never install anything: pip-audit runs
with --no-deps --disable-pip. Unpinned packages can't be checked for known CVEs
because we don't know which version will be installed, so we report them as
INFO findings instead.

One finding per vulnerable package (not per advisory), with the lowest version
that fixes every advisory, because that's the action a developer takes.
"""

from __future__ import annotations

import importlib.util
import sys
import tempfile
from pathlib import Path

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from securecodeai.models import DependencyInfo, Finding, FindingKind, Location, Severity
from securecodeai.requirements import DeclaredPackage, find_manifests, parse_manifest
from securecodeai.scanners.base import Scanner
from securecodeai.utils import ScannerError, parse_json_output, run_command

VULNERABLE_DEP_CWE = "CWE-1395"


class DependencyScanner(Scanner):
    name = "pip-audit"
    description = "Known CVEs in pinned Python dependencies"
    requires_network = True

    def is_available(self) -> bool:
        return importlib.util.find_spec("pip_audit") is not None

    def version(self) -> str | None:
        try:
            from importlib.metadata import version

            return version("pip-audit")
        except Exception:  # noqa: BLE001
            return None

    def scan(self, target: Path) -> list[Finding]:
        manifests = find_manifests(target)
        if not manifests:
            self.warnings.append("no requirements files found")
            return []

        findings: list[Finding] = []
        for manifest in manifests:
            packages, warnings = parse_manifest(manifest, target)
            self.warnings.extend(warnings)
            pinned = [p for p in packages if p.pinned_version]
            for pkg in packages:
                if not pkg.pinned_version:
                    findings.append(_unpinned_finding(pkg))
            if pinned:
                findings.extend(self._audit(pinned))
        return findings

    def _audit(self, pinned: list[DeclaredPackage]) -> list[Finding]:
        by_name = {p.normalized: p for p in pinned}
        with tempfile.TemporaryDirectory() as tmp:
            req_file = Path(tmp) / "requirements.txt"
            req_file.write_text("\n".join(f"{p.name}=={p.pinned_version}" for p in pinned) + "\n")
            cmd = [
                sys.executable, "-m", "pip_audit",
                "-r", str(req_file),
                "--no-deps", "--disable-pip",
                "--format", "json",
                "--progress-spinner", "off",
            ]  # fmt: skip
            proc = run_command(cmd, timeout=300)

        if proc.returncode not in (0, 1):
            raise ScannerError(f"pip-audit exited with {proc.returncode}: {proc.stderr.strip()[-500:]}")
        data = parse_json_output(proc.stdout, self.name, proc.stderr)

        findings = []
        for dep in data.get("dependencies", []):
            vulns = _dedupe_vulns(dep.get("vulns") or [])
            if not vulns:
                continue
            declared = by_name.get(canonicalize_name(dep["name"]))
            if declared is None:
                continue
            findings.append(_vulnerable_finding(declared, dep.get("version"), vulns))
        return findings


def _dedupe_vulns(vulns: list[dict]) -> list[dict]:
    seen: dict[str, dict] = {}
    for vuln in vulns:
        seen.setdefault(vuln.get("id", ""), vuln)
    return list(seen.values())


def recommended_fix(current: str | None, vulns: list[dict]) -> str | None:
    """Lowest version that is >= the first fix of every advisory that has a fix."""
    try:
        cur = Version(current) if current else None
    except InvalidVersion:
        cur = None
    needed: list[Version] = []
    for vuln in vulns:
        fixes = []
        for raw in vuln.get("fix_versions") or []:
            try:
                v = Version(raw)
            except InvalidVersion:
                continue
            if cur is None or v > cur:
                fixes.append(v)
        if fixes:
            needed.append(min(fixes))
    return str(max(needed)) if needed else None


def _advisory_label(vuln: dict) -> str:
    cves = [a for a in vuln.get("aliases", []) if a.startswith("CVE-")]
    return cves[0] if cves else vuln.get("id", "?")


def _vulnerable_finding(pkg: DeclaredPackage, version: str | None, vulns: list[dict]) -> Finding:
    fix = recommended_fix(version, vulns)
    ids: list[str] = []
    for vuln in vulns:
        ids.append(vuln.get("id", ""))
        ids.extend(vuln.get("aliases", []))
    labels = sorted({_advisory_label(v) for v in vulns})
    count = len(vulns)
    shown = ", ".join(labels[:4]) + (f" and {len(labels) - 4} more" if len(labels) > 4 else "")
    action = f"Upgrade to {fix} or later." if fix else "No fixed version is published for at least one advisory."
    return Finding(
        tool="pip-audit",
        rule_id="vulnerable-dependency",
        kind=FindingKind.DEPENDENCY,
        title=f"{pkg.name} {version} has {count} known vulnerabilit{'y' if count == 1 else 'ies'}",
        message=f"Known advisories: {shown}. {action} "
        "(pip-audit does not report CVSS severity; treat as medium until triaged.)",
        severity=Severity.MEDIUM,
        cwe=VULNERABLE_DEP_CWE,
        location=Location(file=pkg.file, start_line=pkg.line, end_line=pkg.line),
        snippet=pkg.raw,
        dependency=DependencyInfo(
            package=pkg.name,
            version=version,
            fixed_version=fix,
            advisory_ids=sorted({i for i in ids if i}),
        ),
        references=[f"https://osv.dev/vulnerability/{vulns[0].get('id')}"] if vulns else [],
    )


def _unpinned_finding(pkg: DeclaredPackage) -> Finding:
    return Finding(
        tool="pip-audit",
        rule_id="unpinned-dependency",
        kind=FindingKind.DEPENDENCY,
        title=f"{pkg.name} is not pinned to an exact version",
        message="Without an exact pin (==) the installed version can change between "
        "installs and cannot be checked for known vulnerabilities.",
        severity=Severity.INFO,
        location=Location(file=pkg.file, start_line=pkg.line, end_line=pkg.line),
        snippet=pkg.raw,
        dependency=DependencyInfo(package=pkg.name),
    )
