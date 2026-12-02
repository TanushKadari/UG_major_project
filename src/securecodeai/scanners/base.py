"""The interface every scanner implements.

To add a new detector: subclass `Scanner`, set `name`, implement `scan()` so
it returns a list of `Finding`s, and register it in `scanners/__init__.py`.
`run()` takes care of timing, availability checks and error handling, so one
broken tool never stops the whole scan.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import ClassVar

from securecodeai.models import Finding, ToolRun, ToolStatus
from securecodeai.utils import ScannerError


class Scanner(ABC):
    name: ClassVar[str]
    description: ClassVar[str] = ""
    requires_network: ClassVar[bool] = False

    def __init__(self) -> None:
        self.warnings: list[str] = []

    def is_available(self) -> bool:
        return True

    def unavailable_reason(self) -> str:
        """Shown in the Tools table when `is_available()` is False."""
        return "not installed"

    def version(self) -> str | None:
        return None

    @abstractmethod
    def scan(self, target: Path) -> list[Finding]:
        """Scan `target` (a directory or a single file) and return findings."""

    def run(self, target: Path, offline: bool = False) -> tuple[ToolRun, list[Finding]]:
        self.warnings = []
        started = time.perf_counter()

        def elapsed() -> float:
            return round(time.perf_counter() - started, 2)

        if offline and self.requires_network:
            return ToolRun(name=self.name, status=ToolStatus.SKIPPED, message="offline mode"), []
        if not self.is_available():
            return (
                ToolRun(name=self.name, status=ToolStatus.SKIPPED, message=self.unavailable_reason()),
                [],
            )

        version = self.version()
        try:
            findings = self.scan(target)
        except ScannerError as exc:
            return (
                ToolRun(
                    name=self.name,
                    status=ToolStatus.FAILED,
                    version=version,
                    duration_s=elapsed(),
                    message=str(exc),
                ),
                [],
            )
        except Exception as exc:  # noqa: BLE001 - a buggy wrapper must not kill the scan
            return (
                ToolRun(
                    name=self.name,
                    status=ToolStatus.FAILED,
                    version=version,
                    duration_s=elapsed(),
                    message=f"unexpected error: {exc!r}",
                ),
                [],
            )

        return (
            ToolRun(
                name=self.name,
                status=ToolStatus.OK,
                version=version,
                duration_s=elapsed(),
                findings=len(findings),
                message="; ".join(self.warnings) or None,
            ),
            findings,
        )
