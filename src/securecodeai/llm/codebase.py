"""Collect the source files to show the LLM, with numbered lines.

Numbering every line lets the model point at an exact line, which we then
check against the real file (LLMs sometimes invent line numbers or files).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from securecodeai.utils import DEFAULT_EXCLUDES, iter_files, to_relative

LLM_SOURCE_PATTERNS = ("*.py",)
# Test code isn't deployed, so reviewing it wastes quota and invites noise.
LLM_SKIP_DIRS = (*DEFAULT_EXCLUDES, "tests", "test")


@dataclass(frozen=True)
class SourceFile:
    path: str  # relative to the scan root, POSIX style
    lines: tuple[str, ...]

    def render(self) -> str:
        width = len(str(len(self.lines)))
        # Neutralise a closing tag inside the code so it can't end the block early
        # (a simple prompt-injection trick).
        safe_lines = [line.replace("</file", "<\\/file") for line in self.lines]
        body = "\n".join(f"{n:>{width}} | {line}" for n, line in enumerate(safe_lines, start=1))
        return f'<file path="{self.path}">\n{body}\n</file>'

    @property
    def size(self) -> int:
        return len(self.render())

    def line(self, number: int) -> str | None:
        if 1 <= number <= len(self.lines):
            return self.lines[number - 1]
        return None

    def find(self, evidence: str) -> int | None:
        """Line number whose text contains `evidence` (used to repair wrong line numbers)."""
        needle = " ".join(evidence.split())
        if len(needle) < 8:
            return None
        for number, text in enumerate(self.lines, start=1):
            if needle in " ".join(text.split()):
                return number
        return None


def collect_sources(target: Path, max_file_chars: int = 60_000) -> tuple[list[SourceFile], list[str]]:
    """Return (files, skipped) where skipped lists files too large to send."""
    files: list[SourceFile] = []
    skipped: list[str] = []
    for path in iter_files(target, LLM_SOURCE_PATTERNS, excludes=LLM_SKIP_DIRS):
        rel = to_relative(target, path)
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if len(text) > max_file_chars:
            skipped.append(rel)
            continue
        if text.strip():
            files.append(SourceFile(path=rel, lines=tuple(text.splitlines())))
    return files, skipped


def batch_files(files: list[SourceFile], max_chars: int) -> list[list[SourceFile]]:
    """Split files into requests of at most `max_chars` (a file is never split)."""
    batches: list[list[SourceFile]] = []
    current: list[SourceFile] = []
    size = 0
    for source in files:
        if current and size + source.size > max_chars:
            batches.append(current)
            current, size = [], 0
        current.append(source)
        size += source.size
    if current:
        batches.append(current)
    return batches


def render_files(files: list[SourceFile]) -> str:
    return "\n\n".join(source.render() for source in files)
