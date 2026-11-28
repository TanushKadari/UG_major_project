"""Hallucinated and typosquatted packages.

AI assistants sometimes invent package names. If an attacker registers that
name, `pip install` pulls in their code ("slopsquatting"). Ordinary CVE scanners
miss this entirely because the package either doesn't exist yet or has no
advisories. For every declared package we ask PyPI:

  * Does it exist at all?                   -> no: HIGH (hallucinated name)
  * Is its name one typo away from a very
    popular package?                        -> possible typosquat (severity by age)
  * Was it first published very recently?   -> LOW (new, unproven package)
  * Does the pinned version exist?          -> no: LOW (hallucinated version)
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import lru_cache
from importlib.resources import files
from pathlib import Path

import requests
from packaging.utils import canonicalize_name

from securecodeai import __version__
from securecodeai.models import DependencyInfo, Finding, FindingKind, Location, Severity
from securecodeai.requirements import DeclaredPackage, find_manifests, parse_manifest
from securecodeai.scanners.base import Scanner
from securecodeai.utils import ScannerError

UNTRUSTED_COMPONENT_CWE = "CWE-1357"
PYPI_URL = os.environ.get("SCAI_PYPI_URL", "https://pypi.org/pypi")
NEW_PACKAGE_DAYS = 30
YOUNG_PACKAGE_DAYS = 90
ESTABLISHED_PACKAGE_DAYS = 730


@dataclass
class PackageInfo:
    exists: bool
    versions: set[str]
    first_release: datetime | None


class PyPIClient:
    def __init__(self, base_url: str = PYPI_URL, timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers["User-Agent"] = f"securecodeai/{__version__}"
        self._cache: dict[str, PackageInfo] = {}

    def lookup(self, name: str) -> PackageInfo:
        key = canonicalize_name(name)
        if key in self._cache:
            return self._cache[key]
        resp = self.session.get(f"{self.base_url}/{key}/json", timeout=self.timeout)
        if resp.status_code == 404:
            info = PackageInfo(exists=False, versions=set(), first_release=None)
        else:
            resp.raise_for_status()
            data = resp.json()
            releases: dict = data.get("releases", {})
            uploads = [
                _parse_time(f.get("upload_time_iso_8601") or f.get("upload_time"))
                for files_ in releases.values()
                for f in files_
            ]
            uploads = [u for u in uploads if u]
            info = PackageInfo(
                exists=True,
                versions=set(releases),
                first_release=min(uploads) if uploads else None,
            )
        self._cache[key] = info
        return info


@lru_cache(maxsize=1)
def popular_packages() -> frozenset[str]:
    text = (files("securecodeai") / "data" / "popular_packages.txt").read_text(encoding="utf-8")
    names = [line.strip() for line in text.splitlines()]
    return frozenset(canonicalize_name(n) for n in names if n and not n.startswith("#"))


def edit_distance(a: str, b: str) -> int:
    """Optimal string alignment distance: Levenshtein plus adjacent swaps.

    Swapped letters ("reqeusts") are the most common typosquat, and plain
    Levenshtein counts a swap as 2 edits, so we count it as 1.
    """
    if a == b:
        return 0
    rows, cols = len(a) + 1, len(b) + 1
    d = [[0] * cols for _ in range(rows)]
    for i in range(rows):
        d[i][0] = i
    for j in range(cols):
        d[0][j] = j
    for i in range(1, rows):
        for j in range(1, cols):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[-1][-1]


def closest_popular(name: str) -> str | None:
    """A popular package whose name is suspiciously close to `name`, if any."""
    name = canonicalize_name(name)
    popular = popular_packages()
    if name in popular or len(name) < 5:
        return None
    max_distance = 1 if len(name) <= 8 else 2
    best: tuple[int, str] | None = None
    for candidate in popular:
        if abs(len(candidate) - len(name)) > max_distance:
            continue
        distance = edit_distance(name, candidate)
        if distance <= max_distance and (best is None or distance < best[0]):
            best = (distance, candidate)
    return best[1] if best else None


class PackageChecker(Scanner):
    name = "package-check"
    description = "Hallucinated, typosquatted and brand-new packages (PyPI lookup)"
    requires_network = True

    def __init__(self, client: PyPIClient | None = None) -> None:
        super().__init__()
        self.client = client or PyPIClient()

    def scan(self, target: Path) -> list[Finding]:
        declared: list[DeclaredPackage] = []
        for manifest in find_manifests(target):
            packages, warnings = parse_manifest(manifest, target)
            declared.extend(packages)
            self.warnings.extend(warnings)
        if not declared:
            self.warnings.append("no requirements files found")
            return []

        findings: list[Finding] = []
        failures = 0
        for pkg in declared:
            try:
                info = self.client.lookup(pkg.name)
            except requests.RequestException as exc:
                failures += 1
                self.warnings.append(f"lookup failed for {pkg.name}: {type(exc).__name__}")
                continue
            findings.extend(self._check(pkg, info))

        if failures and failures == len(declared):
            raise ScannerError("could not reach PyPI for any package")
        return findings

    def _check(self, pkg: DeclaredPackage, info: PackageInfo) -> list[Finding]:
        near = closest_popular(pkg.name)
        if not info.exists:
            hint = f" Did you mean '{near}'?" if near else ""
            return [
                self._finding(
                    pkg,
                    rule_id="package-not-found",
                    title=f"Package '{pkg.name}' does not exist on PyPI",
                    message="This name is not registered on PyPI, which often means an AI "
                    "assistant invented it. Anyone can register it later and ship malicious "
                    f"code to everyone who installs it.{hint}",
                    severity=Severity.HIGH,
                )
            ]

        results: list[Finding] = []
        age_days = _age_days(info.first_release)
        if near:
            if age_days is not None and age_days < YOUNG_PACKAGE_DAYS:
                severity = Severity.HIGH
            elif age_days is not None and age_days < ESTABLISHED_PACKAGE_DAYS:
                severity = Severity.MEDIUM
            else:
                severity = Severity.LOW
            age_text = f"first published {age_days} days ago" if age_days is not None else "age unknown"
            results.append(
                self._finding(
                    pkg,
                    rule_id="possible-typosquat",
                    title=f"'{pkg.name}' looks like a typo of popular package '{near}'",
                    message=f"The name is one or two edits away from '{near}' ({age_text}). "
                    "Check that this is really the package you meant.",
                    severity=severity,
                )
            )
        elif age_days is not None and age_days < NEW_PACKAGE_DAYS:
            results.append(
                self._finding(
                    pkg,
                    rule_id="very-new-package",
                    title=f"'{pkg.name}' was first published {age_days} days ago",
                    message="Very new packages have no track record. Review it before depending on it.",
                    severity=Severity.LOW,
                )
            )

        if pkg.pinned_version and info.versions and pkg.pinned_version not in info.versions:
            results.append(
                self._finding(
                    pkg,
                    rule_id="version-not-found",
                    title=f"{pkg.name}=={pkg.pinned_version} does not exist on PyPI",
                    message="The pinned version was never published, a common sign of a "
                    "hallucinated version number. Installation will fail.",
                    severity=Severity.LOW,
                    cwe=None,
                )
            )
        return results

    def _finding(
        self,
        pkg: DeclaredPackage,
        rule_id: str,
        title: str,
        message: str,
        severity: Severity,
        cwe: str | None = UNTRUSTED_COMPONENT_CWE,
    ) -> Finding:
        return Finding(
            tool=self.name,
            rule_id=rule_id,
            kind=FindingKind.DEPENDENCY,
            title=title,
            message=message,
            severity=severity,
            cwe=cwe,
            location=Location(file=pkg.file, start_line=pkg.line, end_line=pkg.line),
            snippet=pkg.raw,
            dependency=DependencyInfo(package=pkg.name, version=pkg.pinned_version),
            references=[f"https://pypi.org/project/{pkg.normalized}/"],
        )


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _age_days(first_release: datetime | None) -> int | None:
    if first_release is None:
        return None
    return (datetime.now(timezone.utc) - first_release).days
