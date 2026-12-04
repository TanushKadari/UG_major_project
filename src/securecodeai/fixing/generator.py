"""Fixers: turn one issue into proposed edits.

* LLMFixer        - code issues. Asks the LLM for search/replace edits.
* DependencyFixer - dependency issues. No AI needed: the advisory database
                    already says which version fixes the problem, and an
                    invented package name can simply be removed.

A fixer only PROPOSES. Whether the proposal is any good is decided by the
gates in gates.py, never by the fixer's own opinion.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path

from packaging.utils import canonicalize_name

from securecodeai.cwe import cwe_name
from securecodeai.fixing.models import Edit
from securecodeai.llm.client import LLMClient, LLMError
from securecodeai.llm.codebase import collect_sources
from securecodeai.llm.prompts import FIX_SYSTEM, build_fix_prompt
from securecodeai.llm.schemas import FixResponse
from securecodeai.models import Finding, FindingGroup

LINE_NUMBER_PREFIX = re.compile(r"^\s*\d+ \| ?")
EXTRA_FILE_NAMES = ("requirements.txt",)


@dataclass
class Proposal:
    edits: list[Edit] = field(default_factory=list)
    explanation: str = ""
    claimed_fixed: bool | None = None
    error: str | None = None


def issue_summary(group: FindingGroup, findings: list[Finding]) -> dict:
    reports = [(f.tool, f.rule_id, " ".join(f.message.split())[:400]) for f in findings]
    suggestions = list(dict.fromkeys(f.fix for f in findings if f.fix))
    return {
        "title": group.title,
        "cwe": group.cwe,
        "cwe_name": cwe_name(group.cwe) if group.cwe else None,
        "file": group.location.file,
        "line": group.location.start_line,
        "severity": group.severity.value,
        "reports": reports or [("scan", "-", group.title)],
        "suggestions": suggestions[:3],
        "evidence": list(dict.fromkeys(f.evidence for f in findings if f.evidence))[:2],
    }


def strip_line_numbers(text: str) -> str:
    """Undo a common model mistake: copying the "  12 | " line numbers into the search text."""
    lines = text.splitlines()
    non_empty = [line for line in lines if line.strip()]
    if non_empty and all(LINE_NUMBER_PREFIX.match(line) for line in non_empty):
        return "\n".join(LINE_NUMBER_PREFIX.sub("", line, count=1) for line in lines)
    return text


class LLMFixer:
    name = "llm"

    def __init__(self, client: LLMClient, max_chars: int = 100_000) -> None:
        self.client = client
        self.max_chars = max_chars

    def _context(self, root: Path, target_file: str) -> tuple[list, dict[str, str]]:
        files, _ = collect_sources(root)
        files.sort(key=lambda f: (f.path != target_file, f.path))
        chosen, size = [], 0
        for source in files:
            if chosen and size + source.size > self.max_chars:
                continue  # the target file always goes first; others are context while they fit
            chosen.append(source)
            size += source.size
        extra = {}
        for name in EXTRA_FILE_NAMES:
            path = root / name
            if path.is_file() and path.stat().st_size < 20_000:
                extra[name] = path.read_text(encoding="utf-8", errors="replace")
        return chosen, extra

    def propose(self, root: Path, group: FindingGroup, findings: list[Finding], feedback: str | None) -> Proposal:
        files, extra = self._context(root, group.location.file)
        prompt = build_fix_prompt(issue_summary(group, findings), files, extra, feedback)
        try:
            response = self.client.complete_json(FIX_SYSTEM, prompt, FixResponse)
        except LLMError as exc:
            return Proposal(error=f"the AI could not produce a fix: {exc}")
        edits = [
            Edit(file=e.file.strip(), search=strip_line_numbers(e.search), replace=strip_line_numbers(e.replace))
            for e in response.edits
        ]
        if not edits:
            return Proposal(
                explanation=response.explanation, claimed_fixed=response.fixed, error="the AI proposed no edits"
            )
        return Proposal(edits=edits, explanation=response.explanation.strip(), claimed_fixed=response.fixed)


class DependencyFixer:
    """Deterministic fixes for requirements files."""

    name = "dependency"

    def propose(self, root: Path, group: FindingGroup, findings: list[Finding], feedback: str | None) -> Proposal:
        if feedback:
            return Proposal(error="no other automatic fix is available for this dependency")
        finding = next((f for f in findings if f.dependency is not None), None)
        if finding is None or group.location.start_line is None:
            return Proposal(error="not enough information to fix this dependency automatically")
        path = root / group.location.file
        if not path.is_file():
            return Proposal(error=f"{group.location.file} not found")
        lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
        index = group.location.start_line - 1
        if not 0 <= index < len(lines):
            return Proposal(error="the reported line is outside the file")
        old_line = lines[index]
        package = finding.dependency.package

        if finding.rule_id == "vulnerable-dependency":
            fixed = finding.dependency.fixed_version
            if not fixed:
                return Proposal(error=f"no fixed version of {package} has been published yet")
            new_line = pin_requirement(old_line, fixed)
            explanation = f"Upgrade {package} to {fixed}, the lowest version that fixes all known advisories."
        elif finding.rule_id == "package-not-found":
            used_in = imports_of(root, package)
            if used_in:
                return Proposal(
                    error=f"'{package}' does not exist on PyPI but the code imports it ({', '.join(used_in)}); "
                    "replace it by hand with a real package"
                )
            new_line = ""
            explanation = f"Remove '{package}': it does not exist on PyPI and nothing in the code imports it."
        elif finding.rule_id == "possible-typosquat":
            match = re.search(r"popular package '([^']+)'", finding.title)
            if not match:
                return Proposal(error="no suggested package name")
            new_line = rename_requirement(old_line, match.group(1))
            explanation = f"Replace '{package}' with '{match.group(1)}' (check this is the package you meant)."
        else:
            return Proposal(error=f"no automatic fix for '{finding.rule_id}' issues")

        search = old_line.rstrip("\r\n")
        if sum(1 for line in lines if line.rstrip("\r\n") == search) != 1:
            return Proposal(error="the requirement line is not unique in the file")
        return Proposal(
            edits=[Edit(file=group.location.file, search=old_line, replace=new_line)],
            explanation=explanation,
            claimed_fixed=True,
        )


REQUIREMENT = re.compile(
    r"^(?P<indent>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\[[^\]]*\])?"
    r"(?P<spec>[^;#\r\n]*)(?P<rest>[;#][^\r\n]*)?(?P<eol>\r?\n?)$"
)


def pin_requirement(line: str, version: str) -> str:
    match = REQUIREMENT.match(line)
    if not match:
        return line
    rest = f" {match['rest'].strip()}" if match["rest"] else ""
    return f"{match['indent']}{match['name']}{match['extras'] or ''}=={version}{rest}{match['eol']}"


def rename_requirement(line: str, new_name: str) -> str:
    match = REQUIREMENT.match(line)
    if not match:
        return line
    return f"{match['indent']}{new_name}{match['extras'] or ''}{match['spec']}{match['rest'] or ''}{match['eol']}"


def imports_of(root: Path, package: str) -> list[str]:
    """Files that import a module whose name matches the package name."""
    wanted = {canonicalize_name(package).replace("-", "_")}
    users = []
    for path in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                modules.add(node.module.split(".")[0])
        if {canonicalize_name(m).replace("-", "_") for m in modules} & wanted:
            users.append(path.relative_to(root).as_posix())
    return users
