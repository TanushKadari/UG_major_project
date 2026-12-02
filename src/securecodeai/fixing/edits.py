"""Apply a fixer's search/replace edits to a copy of the project, and show the diff.

The fixer never rewrites whole files. It names a piece of existing code
("search") and what it should become ("replace"). That keeps fixes small and
reviewable, and a wrong guess fails loudly instead of silently rewriting code.

Matching is tried three ways, from strict to forgiving:
  1. exact text
  2. ignoring trailing spaces on each line
  3. ignoring indentation (the replacement is re-indented to fit the file)
The search text must match exactly one place, or the edit is refused.
"""

from __future__ import annotations

import difflib
import shutil
from pathlib import Path, PurePosixPath

from securecodeai.fixing.models import Edit
from securecodeai.utils import DEFAULT_EXCLUDES


class EditError(ValueError):
    """An edit could not be applied (the message is shown to the fixer on retry)."""


def copy_project(source: Path, dest: Path) -> Path:
    """A clean working copy (no caches, virtualenvs or databases)."""
    ignore = shutil.ignore_patterns(*DEFAULT_EXCLUDES, "*.pyc", ".scai_cache")
    shutil.copytree(source, dest, ignore=ignore, symlinks=False)
    return dest


def safe_relative(root: Path, file: str) -> Path:
    """Resolve `file` inside `root`, refusing absolute paths and `..` tricks."""
    rel = PurePosixPath(file.replace("\\", "/").strip())
    if not file.strip() or rel.is_absolute() or ".." in rel.parts or rel.parts[0].endswith(":"):
        raise EditError(f"refusing to edit a path outside the project: {file!r}")
    path = (root / Path(*rel.parts)).resolve()
    if not path.is_relative_to(root.resolve()):
        raise EditError(f"refusing to edit a path outside the project: {file!r}")
    return path


def apply_edits(root: Path, edits: list[Edit]) -> list[str]:
    """Apply edits in order, in place under `root`. Returns the changed files (relative)."""
    if not edits:
        raise EditError("the fix contained no edits")
    changed: list[str] = []
    for number, edit in enumerate(edits, start=1):
        path = _locate(root, edit.file) if edit.search.strip() else safe_relative(root, edit.file)
        rel = path.relative_to(root.resolve()).as_posix()
        if not edit.search.strip():
            if path.exists():
                raise EditError(f"edit {number}: 'search' is empty but {rel} already exists")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(_ensure_newline(edit.replace), encoding="utf-8")
        else:
            if not path.is_file():
                raise EditError(f"edit {number}: file {rel} does not exist")
            text = path.read_text(encoding="utf-8")
            try:
                new_text = replace_once(text, edit.search, edit.replace)
            except EditError as exc:
                raise EditError(f"edit {number} in {rel}: {exc}") from None
            path.write_text(new_text, encoding="utf-8")
        if rel not in changed:
            changed.append(rel)
    return changed


def _locate(root: Path, file: str) -> Path:
    """The existing file an edit means. Models sometimes prefix the project folder's name
    ("vuln_flask_app/auth.py"), so leading folders are dropped until a file matches."""
    path = safe_relative(root, file)
    parts = PurePosixPath(file.replace("\\", "/").strip()).parts
    for start in range(1, len(parts)):
        if path.is_file():
            break
        candidate = safe_relative(root, "/".join(parts[start:]))
        if candidate.is_file():
            return candidate
    return path


def replace_once(text: str, search: str, replace: str) -> str:
    count = text.count(search)
    if count == 1:
        return text.replace(search, replace, 1)
    if count > 1:
        raise EditError("the 'search' text appears more than once; include more surrounding lines")

    lines = text.splitlines(keepends=True)
    search_lines = search.strip("\n").splitlines()
    replace_lines = replace.strip("\n").splitlines()
    if not search_lines:
        raise EditError("the 'search' text is empty")

    for normalise, reindent in ((str.rstrip, False), (str.strip, True)):
        wanted = [normalise(s) for s in search_lines]
        hits = [
            i
            for i in range(len(lines) - len(wanted) + 1)
            if [normalise(line.rstrip("\r\n")) for line in lines[i : i + len(wanted)]] == wanted
        ]
        if len(hits) > 1:
            raise EditError("the 'search' text appears more than once; include more surrounding lines")
        if len(hits) == 1:
            start = hits[0]
            end = start + len(wanted)
            newline = "\r\n" if lines[start].endswith("\r\n") else "\n"
            new_block = replace_lines
            if reindent:
                new_block = _reindent(replace_lines, search_lines, lines[start])
            replacement = [line + newline for line in new_block]
            # Keep the file's final-newline state if the match ran to the very end.
            if end == len(lines) and not lines[-1].endswith("\n") and replacement:
                replacement[-1] = replacement[-1].rstrip("\r\n")
            return "".join(lines[:start] + replacement + lines[end:])
    raise EditError("the 'search' text was not found; copy it exactly from the file")


def unified_diff(before_root: Path, after_root: Path, files: list[str]) -> str:
    chunks: list[str] = []
    for rel in sorted(set(files)):
        before = before_root / rel
        after = after_root / rel
        old = before.read_text(encoding="utf-8").splitlines(keepends=True) if before.exists() else []
        new = after.read_text(encoding="utf-8").splitlines(keepends=True) if after.exists() else []
        diff = difflib.unified_diff(
            old,
            new,
            fromfile=f"a/{rel}" if old else "/dev/null",
            tofile=f"b/{rel}" if new else "/dev/null",
        )
        text = "".join(line if line.endswith("\n") else line + "\n\\ No newline at end of file\n" for line in diff)
        if text:
            chunks.append(f"diff --git a/{rel} b/{rel}\n{text}")
    return "".join(chunks)


def changed_files(before_root: Path, after_root: Path) -> list[str]:
    """Files that differ between two copies of the project (added, removed or edited)."""

    def listing(root: Path) -> dict[str, bytes]:
        return {
            p.relative_to(root).as_posix(): p.read_bytes()
            for p in root.rglob("*")
            if p.is_file() and not any(part in DEFAULT_EXCLUDES for part in p.relative_to(root).parts)
        }

    old, new = listing(before_root), listing(after_root)
    return sorted(rel for rel in old.keys() | new.keys() if old.get(rel) != new.get(rel))


def added_lines(diff: str) -> list[str]:
    return [line[1:] for line in diff.splitlines() if line.startswith("+") and not line.startswith("+++")]


def map_line(old_lines: list[str], new_lines: list[str], line: int) -> tuple[int, int]:
    """Where does old line `line` (1-based) sit in the new file? Returns a (start, end) range."""
    matcher = difflib.SequenceMatcher(a=old_lines, b=new_lines, autojunk=False)
    index = line - 1
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if i1 <= index < i2:  # inserts have i1 == i2, so they never contain an old line
            if tag == "equal":
                mapped = j1 + (index - i1) + 1
                return mapped, mapped
            return j1 + 1, max(j2, j1 + 1)
    return len(new_lines), len(new_lines)


def _ensure_newline(text: str) -> str:
    return text if text.endswith("\n") else text + "\n"


def _indent_of(line: str) -> str:
    return line[: len(line) - len(line.lstrip())]


def _reindent(replace_lines: list[str], search_lines: list[str], first_file_line: str) -> list[str]:
    """Shift the replacement so its indentation matches where the search text was found."""
    search_base = _indent_of(next((s for s in search_lines if s.strip()), ""))
    file_base = _indent_of(first_file_line.rstrip("\r\n"))
    shifted = []
    for line in replace_lines:
        if line.startswith(search_base):
            shifted.append(file_base + line[len(search_base) :] if line.strip() else "")
        else:
            shifted.append(file_base + line.lstrip() if line.strip() else "")
    return shifted
