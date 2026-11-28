"""Find and parse Python dependency manifests (requirements*.txt).

Both the dependency scanner (known CVEs) and the package checker (hallucinated
or typosquatted names) need the same list of declared packages with their line
numbers, so parsing lives here.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from securecodeai.utils import iter_files, to_relative

MANIFEST_PATTERNS = ("*requirements*.txt", "requirements/*.txt")


@dataclass(frozen=True)
class DeclaredPackage:
    file: str  # relative to scan root
    line: int
    raw: str
    name: str  # as written
    normalized: str  # PEP 503 canonical name
    specifier: str
    pinned_version: str | None  # set only for exact "==" pins


def find_manifests(root: Path) -> list[Path]:
    seen: dict[Path, None] = {}
    for path in iter_files(root, MANIFEST_PATTERNS):
        seen[path.resolve()] = None
    return list(seen)


def parse_manifest(path: Path, root: Path) -> tuple[list[DeclaredPackage], list[str]]:
    """Return (packages, warnings). Options (-r, -e, --index-url) and URLs are skipped."""
    packages: list[DeclaredPackage] = []
    warnings: list[str] = []
    rel = to_relative(root, path)
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        return [], [f"could not read {rel}: {exc}"]

    pending = ""
    pending_line = 0
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if pending:
            line = pending + " " + line
        else:
            pending_line = number
        if line.endswith("\\"):
            pending = line[:-1].strip()
            continue
        pending = ""

        line = _strip_comment(line)
        if not line or line.startswith("-") or "://" in line:
            continue
        try:
            req = Requirement(line)
        except InvalidRequirement:
            warnings.append(f"{rel}:{pending_line}: could not parse '{line[:60]}'")
            continue

        pinned = None
        specs = list(req.specifier)
        if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
            pinned = specs[0].version
        packages.append(
            DeclaredPackage(
                file=rel,
                line=pending_line,
                raw=line,
                name=req.name,
                normalized=canonicalize_name(req.name),
                specifier=str(req.specifier),
                pinned_version=pinned,
            )
        )
    return packages, warnings


def _strip_comment(line: str) -> str:
    """Remove comments and per-requirement pip options such as --hash=..."""
    if line.startswith("#"):
        return ""
    if " #" in line:
        line = line.split(" #", 1)[0]
    if not line.startswith("-") and " --" in line:
        line = line.split(" --", 1)[0]
    return line.strip()
