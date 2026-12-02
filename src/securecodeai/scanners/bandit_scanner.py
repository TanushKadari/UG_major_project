"""Bandit: Python-specific static analysis (AST-based checks like B608, B602)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

from securecodeai.cwe import normalize_cwe
from securecodeai.models import Finding, FindingKind, Location, Severity
from securecodeai.scanners.base import Scanner
from securecodeai.utils import DEFAULT_EXCLUDES, parse_json_output, run_command, to_relative

# Bandit attaches a CWE to every check, but a few are imprecise and stop
# Bandit's finding from lining up with Semgrep's for the same issue.
BANDIT_CWE_OVERRIDES: dict[str, str] = {
    "B102": "CWE-95",  # exec_used: Bandit says CWE-78 (OS command); it is code injection
    "B201": "CWE-489",  # flask_debug_true: Bandit says CWE-94; the weakness is active debug code
    "B307": "CWE-95",  # eval: Bandit says CWE-78; eval is code injection
    "B506": "CWE-502",  # yaml_load: Bandit says CWE-20; unsafe YAML load is deserialisation
}


class BanditScanner(Scanner):
    name = "bandit"
    description = "Python AST security linter"

    def __init__(self, ignore_suppressions: bool = False) -> None:
        super().__init__()
        # When verifying a fix we ignore "# nosec" comments, so a fix can't pass by hiding the issue.
        self.ignore_suppressions = ignore_suppressions

    def is_available(self) -> bool:
        return importlib.util.find_spec("bandit") is not None

    def version(self) -> str | None:
        try:
            from importlib.metadata import version

            return version("bandit")
        except Exception:  # noqa: BLE001
            return None

    def scan(self, target: Path) -> list[Finding]:
        exclude = ",".join(f"*/{d}/*" for d in DEFAULT_EXCLUDES)
        cmd = [sys.executable, "-m", "bandit", "-r", str(target), "-f", "json", "-q", "-x", exclude]
        if self.ignore_suppressions:
            cmd.append("--ignore-nosec")
        proc = run_command(cmd)
        # Bandit exits with 1 when it finds issues; that is not a failure.
        data = parse_json_output(proc.stdout, self.name, proc.stderr)

        errors = data.get("errors", [])
        if errors:
            self.warnings.append(f"{len(errors)} file(s) could not be parsed")

        findings: list[Finding] = []
        for item in data.get("results", []):
            rel = to_relative(target, item["filename"])
            line_range = item.get("line_range") or [item.get("line_number")]
            test_id = item.get("test_id", "unknown")
            cwe = BANDIT_CWE_OVERRIDES.get(test_id) or normalize_cwe(item.get("issue_cwe"))
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=test_id,
                    kind=FindingKind.CODE,
                    title=item.get("test_name", "bandit issue").replace("_", " "),
                    message=item.get("issue_text", ""),
                    severity=Severity.parse(item.get("issue_severity")),
                    tool_severity=item.get("issue_severity"),
                    tool_confidence=item.get("issue_confidence"),
                    cwe=cwe,
                    location=Location(
                        file=rel,
                        start_line=item.get("line_number"),
                        end_line=max(line_range) if line_range else None,
                    ),
                    snippet=_clean_bandit_code(item.get("code")),
                    references=[u for u in [item.get("more_info")] if u],
                )
            )
        return findings


def _clean_bandit_code(code: str | None) -> str | None:
    """Bandit prefixes each code line with its line number; strip that."""
    if not code:
        return None
    lines = []
    for raw in code.rstrip().splitlines():
        head, _, rest = raw.partition(" ")
        lines.append(rest if head.isdigit() else raw)
    return "\n".join(lines).rstrip() or None
