"""Small helpers shared by the scanners."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

# Directories we never scan: virtualenvs, caches, build output, VCS metadata.
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".hg",
    ".venv",
    "venv",
    "env",
    ".tox",
    ".nox",
    "node_modules",
    "__pycache__",
    "site-packages",
    "build",
    "dist",
    ".mypy_cache",
    ".pytest_cache",
)


class ScannerError(RuntimeError):
    """A scanner could not produce results (crashed, bad output, missing binary)."""


_QUIET_ENV = {
    # Stop tools from phoning home; scans must work offline and be reproducible.
    "SEMGREP_ENABLE_VERSION_CHECK": "0",
    "SEMGREP_SEND_METRICS": "off",
    "PYTHONIOENCODING": "utf-8",
}


def run_command(cmd: list[str], cwd: Path | None = None, timeout: int = 600) -> subprocess.CompletedProcess:
    """Run an external tool and capture its output. Never uses a shell."""
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
            env={**os.environ, **_QUIET_ENV},
        )
    except FileNotFoundError as exc:
        raise ScannerError(f"executable not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(f"timed out after {timeout}s: {' '.join(cmd[:3])} ...") from exc


def parse_json_output(text: str, tool: str, stderr: str = "") -> Any:
    """Parse a tool's JSON stdout, raising a helpful error if it isn't JSON."""
    text = text.strip()
    if not text:
        raise ScannerError(f"{tool} produced no output. stderr: {stderr.strip()[:500]}")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Some tools print a warning line before the JSON document.
        start = text.find("{")
        if start > 0:
            try:
                return json.loads(text[start:])
            except json.JSONDecodeError:
                pass
        raise ScannerError(f"{tool} did not return valid JSON. stderr: {stderr.strip()[:500]}") from None


def find_executable(name: str) -> str | None:
    """Find a console script, preferring the one next to the running Python."""
    local = Path(sys.executable).parent / name
    if local.exists():
        return str(local)
    if os.name == "nt":
        local_exe = local.with_suffix(".exe")
        if local_exe.exists():
            return str(local_exe)
    return shutil.which(name)


def to_relative(root: Path, path: str | Path) -> str:
    """Path relative to the scan root, with forward slashes (stable across OSes)."""
    p = Path(path).resolve()
    root = root.resolve()
    base = root if root.is_dir() else root.parent
    return p.relative_to(base).as_posix() if p.is_relative_to(base) else p.as_posix()


def read_snippet(root: Path, rel_file: str, start: int | None, end: int | None, max_lines: int = 6) -> str | None:
    """Read the source lines a finding points at (Semgrep CE no longer returns them)."""
    if not start:
        return None
    base = root if root.is_dir() else root.parent
    path = base / rel_file
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None
    end = end or start
    end = min(end, start + max_lines - 1)
    selected = lines[start - 1 : end]
    return "\n".join(selected).rstrip() or None


def stage_copy(target: Path, dest: Path, max_file_bytes: int = 2_000_000) -> Path:
    """Copy the scan target into `dest` (skipping excluded dirs and huge files).

    Used by Semgrep: run inside a git repo it silently skips untracked files and
    anything under tests/, so we scan a clean copy with our own ignore file.
    Relative paths inside the copy match the original target.
    """
    dest.mkdir(parents=True, exist_ok=True)
    if target.is_file():
        shutil.copy2(target, dest / target.name)
        return dest

    def ignore(directory: str, names: list[str]) -> set[str]:
        skipped = set()
        for name in names:
            full = Path(directory) / name
            if name in DEFAULT_EXCLUDES or full.is_file() and full.stat().st_size > max_file_bytes:
                skipped.add(name)
        return skipped

    shutil.copytree(target, dest, ignore=ignore, dirs_exist_ok=True, symlinks=False)
    return dest


def iter_files(root: Path, patterns: tuple[str, ...], excludes: tuple[str, ...] = DEFAULT_EXCLUDES):
    """Yield files under root matching any glob pattern, skipping excluded dirs."""
    if root.is_file():
        if any(root.match(p) for p in patterns):
            yield root
        return
    for pattern in patterns:
        for path in sorted(root.rglob(pattern)):
            if any(part in excludes for part in path.relative_to(root).parts):
                continue
            if path.is_file():
                yield path
