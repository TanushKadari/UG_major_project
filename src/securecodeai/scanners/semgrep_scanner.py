"""Semgrep: pattern- and taint-based rules.

By default we run only SecureCodeAI's own rules (src/securecodeai/rules/semgrep),
which works offline and keeps results reproducible. Registry rule packs such
as "p/python" can be added with `--semgrep-config p/python` when online.
"""

from __future__ import annotations

import tempfile
from importlib.resources import files
from pathlib import Path

from securecodeai.cwe import normalize_cwe
from securecodeai.models import Finding, FindingKind, Location, Severity
from securecodeai.scanners.base import Scanner
from securecodeai.utils import (
    DEFAULT_EXCLUDES,
    ScannerError,
    find_executable,
    parse_json_output,
    read_snippet,
    run_command,
    stage_copy,
)


def builtin_rules_dir() -> Path:
    return Path(str(files("securecodeai") / "rules" / "semgrep"))


class SemgrepScanner(Scanner):
    name = "semgrep"
    description = "Pattern and taint rules (SecureCodeAI custom rule set)"

    def __init__(
        self, extra_configs: list[str] | None = None, use_builtin: bool = True, ignore_suppressions: bool = False
    ) -> None:
        super().__init__()
        self.ignore_suppressions = ignore_suppressions  # ignore "# nosemgrep" comments (used when verifying fixes)
        self.configs: list[str] = []
        if use_builtin:
            self.configs.append(str(builtin_rules_dir()))
        self.configs.extend(extra_configs or [])

    def _exe(self) -> str | None:
        return find_executable("semgrep")

    def is_available(self) -> bool:
        return self._exe() is not None

    def version(self) -> str | None:
        # `semgrep --version` phones home and can hang offline; read package metadata.
        try:
            from importlib.metadata import version

            return version("semgrep")
        except Exception:  # noqa: BLE001
            return None

    def scan(self, target: Path) -> list[Finding]:
        exe = self._exe()
        if not exe:
            raise ScannerError("semgrep is not installed")
        if not self.configs:
            raise ScannerError("no semgrep rule configs given")

        cmd = [
            exe, "scan", "--json", "--metrics=off", "--disable-version-check", "--quiet",
            "--no-git-ignore",
        ]  # fmt: skip
        if self.ignore_suppressions:
            cmd.append("--disable-nosem")
        for config in self.configs:
            cmd += ["--config", config]
        for excluded in DEFAULT_EXCLUDES:
            cmd += ["--exclude", excluded]
        cmd.append(".")

        # Semgrep's default ignore list skips tests/ and, inside a git repo, any
        # untracked file. AI-generated code is often uncommitted, so we scan a
        # staged copy that carries its own (empty) .semgrepignore instead.
        with tempfile.TemporaryDirectory(prefix="scai-semgrep-") as tmp:
            staged = stage_copy(target, Path(tmp) / "target")
            (staged / ".semgrepignore").write_text("# SecureCodeAI: scan everything we were given\n")
            proc = run_command(cmd, cwd=staged)
        if proc.returncode not in (0, 1):
            raise ScannerError(f"semgrep exited with code {proc.returncode}: {proc.stderr.strip()[:500]}")
        data = parse_json_output(proc.stdout, self.name, proc.stderr)

        errors = data.get("errors", [])
        if errors:
            self.warnings.append(f"{len(errors)} semgrep error(s), e.g. {errors[0].get('message', '')[:120]}")

        findings: list[Finding] = []
        for item in data.get("results", []):
            extra = item.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            rel = Path(item["path"]).as_posix().removeprefix("./")
            start = item.get("start", {}).get("line")
            end = item.get("end", {}).get("line")
            rule_id = item.get("check_id", "unknown").split(".")[-1]
            # Prefer the rule's declared impact (HIGH/MEDIUM/LOW) over ERROR/WARNING.
            raw_severity = meta.get("impact") or extra.get("severity")
            refs = meta.get("references") or []
            if isinstance(refs, str):
                refs = [refs]
            findings.append(
                Finding(
                    tool=self.name,
                    rule_id=rule_id,
                    kind=FindingKind.CODE,
                    title=meta.get("title") or rule_id.replace("-", " "),
                    message=" ".join(extra.get("message", "").split()),
                    severity=Severity.parse(raw_severity),
                    tool_severity=str(raw_severity) if raw_severity else None,
                    tool_confidence=meta.get("confidence"),
                    cwe=normalize_cwe(meta.get("cwe")),
                    location=Location(file=rel, start_line=start, end_line=end),
                    snippet=read_snippet(target, rel, start, end),
                    references=list(refs),
                )
            )
        return findings
