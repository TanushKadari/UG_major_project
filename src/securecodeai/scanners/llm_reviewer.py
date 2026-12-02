"""The fifth inspector: an LLM reviewing the code like a human security engineer.

It catches what rule-based scanners can't see, such as a missing ownership
check (IDOR). It never sees the other scanners' results, so its findings are
independent evidence.

Every LLM finding is checked against the real code before we accept it:
  * the file must be one we actually sent;
  * the line must exist, and if the quoted evidence isn't on that line we
    look for it elsewhere in the file and fix the line number;
  * anything we can't place is dropped and counted (`dropped_findings`),
    because a finding pointing at nothing is a hallucination.
"""

from __future__ import annotations

from pathlib import Path

from securecodeai.cwe import normalize_cwe
from securecodeai.llm.client import LLMClient, LLMError
from securecodeai.llm.codebase import SourceFile, batch_files, collect_sources
from securecodeai.llm.prompts import DETECT_SYSTEM, build_detect_prompt
from securecodeai.llm.schemas import DetectResponse, LLMFinding
from securecodeai.models import Finding, FindingKind, Location, Severity
from securecodeai.scanners.base import Scanner
from securecodeai.utils import ScannerError

LLM_TOOL = "llm-review"


class LLMReviewer(Scanner):
    name = LLM_TOOL
    description = "AI security review for issues rules can't see (Gemini / Ollama)"
    requires_network = True

    def __init__(
        self,
        client: LLMClient | None = None,
        unavailable: str | None = None,
        max_chars: int = 100_000,
    ) -> None:
        super().__init__()
        self.client = client
        self._unavailable = unavailable
        self.max_chars = max_chars
        # A local Ollama model works offline; cloud models don't. With no client at all,
        # report the missing configuration rather than "offline".
        self.requires_network = client is not None and client.provider != "ollama"  # type: ignore[misc]

    def is_available(self) -> bool:
        return self.client is not None

    def unavailable_reason(self) -> str:
        return self._unavailable or "no LLM configured (run with --llm and set GEMINI_API_KEY)"

    def version(self) -> str | None:
        return self.client.label if self.client else None

    def scan(self, target: Path) -> list[Finding]:
        assert self.client is not None
        files, skipped = collect_sources(target)
        if skipped:
            self.warnings.append(f"skipped {len(skipped)} very large file(s): {', '.join(skipped[:3])}")
        if not files:
            self.warnings.append("no Python files to review")
            return []

        all_paths = [f.path for f in files]
        by_path = {f.path: f for f in files}
        findings: list[Finding] = []
        dropped = 0
        batches = batch_files(files, self.max_chars)
        for batch in batches:
            try:
                response = self.client.complete_json(
                    DETECT_SYSTEM, build_detect_prompt(batch, all_paths), DetectResponse
                )
            except LLMError as exc:
                raise ScannerError(str(exc)) from None
            for item in response.findings:
                finding = to_finding(item, by_path)
                if finding is None:
                    dropped += 1
                else:
                    findings.append(finding)

        if dropped:
            self.client.usage.dropped_findings += dropped
            self.warnings.append(f"dropped {dropped} finding(s) pointing at files/lines that don't exist")
        if len(batches) > 1:
            self.warnings.append(f"project sent in {len(batches)} parts")
        return findings


def _match_path(raw: str, by_path: dict[str, SourceFile]) -> SourceFile | None:
    path = raw.strip().replace("\\", "/").removeprefix("./").lstrip("/")
    if path in by_path:
        return by_path[path]
    # The model sometimes adds or drops a leading folder name.
    candidates = [s for p, s in by_path.items() if path.endswith("/" + p) or p.endswith("/" + path)]
    return candidates[0] if len(candidates) == 1 else None


def _first_code_line(evidence: str) -> str:
    return next((line.strip() for line in evidence.splitlines() if line.strip()), "")


def _same_code(a: str, b: str) -> bool:
    return " ".join(a.split()) in " ".join(b.split())


def to_finding(item: LLMFinding, by_path: dict[str, SourceFile]) -> Finding | None:
    """Convert one LLM finding into a Finding, or None if it can't be placed in the real code."""
    source = _match_path(item.file, by_path)
    if source is None:
        return None

    line = item.line
    actual = source.line(line)
    evidence = _first_code_line(item.evidence)
    if evidence and (actual is None or not _same_code(evidence, actual)):
        relocated = source.find(evidence)
        if relocated is not None:
            line = relocated
        elif actual is None:
            return None
    elif actual is None:
        return None

    end = item.end_line if item.end_line and line <= item.end_line <= line + 30 else line
    end = min(end, len(source.lines))
    snippet = "\n".join(source.lines[line - 1 : min(end, line + 5)]).rstrip() or None
    cwe = normalize_cwe(item.cwe)
    return Finding(
        tool=LLM_TOOL,
        rule_id=f"llm-{cwe.lower()}" if cwe else "llm-issue",
        kind=FindingKind.CODE,
        title=item.title.strip() or "Issue reported by AI review",
        message=item.explanation.strip(),
        severity=Severity.parse(item.severity),
        tool_severity=item.severity,
        tool_confidence=f"{item.confidence:.2f}",
        cwe=cwe,
        location=Location(file=source.path, start_line=line, end_line=end),
        snippet=snippet,
        fix=item.fix.strip() or None,
    )
