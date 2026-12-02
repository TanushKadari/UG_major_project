"""Apply a fixer's search/replace edits to a copy of the project, and show the diff.

The fixer never rewrites whole files. It names a piece of existing code
("search") and what it should become ("replace"). That keeps fixes small and
reviewable, and a wrong guess fails loudly instead of silently rewriting code.

Matching is tried three ways, from strict to forgiving:
  1. exact text
  2. ignoring trailing spaces on each line
  3. ignoring indentation (the replacement is re-indented to fit the file)
The search text must match exactly one place, or the edit is refused.

Two common model habits are handled on purpose (both seen in live runs):
  * "search" == "replace" for a line that isn't in the file means "add this
    line". For import lines we add them to the file's import block; anything
    else is refused with an explanation of how to add lines.
  * When the search text isn't found, the error shows the closest real text in
    the file, so the next attempt can copy it correctly instead of guessing again.
"""

from __future__ import annotations

import ast
import difflib
import re
import shutil
from pathlib import Path, PurePosixPath

from securecodeai.fixing.models import Edit
from securecodeai.utils import DEFAULT_EXCLUDES


class EditError(ValueError):
    """An edit could not be applied (the message, and any hint lines, are shown to the fixer on retry)."""

    def __init__(self, message: str, hints: list[str] | None = None) -> None:
        super().__init__(message)
        self.hints = hints or []


IMPORT_LINE = re.compile(
    r"^(import\s+[\w.]+(\s+as\s+\w+)?(\s*,\s*[\w.]+(\s+as\s+\w+)?)*|from\s+[.\w]+\s+import\s+[^()]+)$"
)
HOW_TO_ADD = "To add new lines, put an existing line in 'search' and that same line plus the new lines in 'replace'."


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
                if _same_lines(edit.search, edit.replace):
                    new_text = add_lines(text, edit.search)
                else:
                    new_text = replace_once(text, edit.search, edit.replace)
            except EditError as exc:
                raise EditError(f"edit {number} in {rel}: {exc}", exc.hints) from None
            if new_text == text:
                continue  # the edit asked for something that is already there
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
    closest = closest_block(lines, search_lines)
    if closest:
        hints = ["The closest text in the file is:"] + [f"    {line.rstrip()}" for line in closest]
        raise EditError("the 'search' text was not found; copy it exactly from the file", hints)
    raise EditError("the 'search' text was not found, and nothing in this file looks like it", [HOW_TO_ADD])


def _same_lines(a: str, b: str) -> bool:
    return [line.rstrip() for line in a.strip("\n").splitlines()] == [
        line.rstrip() for line in b.strip("\n").splitlines()
    ]


def add_lines(text: str, block: str) -> str:
    """Handle an edit whose search and replace are identical.

    If the text is already in the file, nothing changes. If it is a set of import
    lines, they are added at the end of the file's leading import block (which is
    what the model meant). Anything else can't be placed safely, so it is refused.
    """
    wanted = [line.strip() for line in block.strip("\n").splitlines() if line.strip()]
    existing = {line.strip() for line in text.splitlines()}
    missing = [line for line in wanted if line not in existing]
    if not missing:
        return text
    if not all(IMPORT_LINE.match(line) for line in wanted):
        raise EditError("'search' and 'replace' are identical, and that text is not in the file", [HOW_TO_ADD])
    lines = text.splitlines(keepends=True)
    newline = "\r\n" if lines and lines[0].endswith("\r\n") else "\n"
    index = _import_insert_index(text, lines)
    if index > 0 and not lines[index - 1].endswith(("\n", "\r\n")):
        lines[index - 1] += newline
    return "".join(lines[:index] + [line + newline for line in missing] + lines[index:])


def _import_insert_index(text: str, lines: list[str]) -> int:
    """0-based line index just after the leading block of imports (or the docstring / header comments)."""
    try:
        body = ast.parse(text).body
    except SyntaxError:
        body = None
    if body is not None:
        index = 0
        for position, node in enumerate(body):
            is_docstring = position == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
            if isinstance(node, ast.Import | ast.ImportFrom) or is_docstring:
                index = node.end_lineno or index
            else:
                break
        if index:
            return index
    # No imports or docstring (or unparsable): go after shebang / comment / blank header lines.
    index = 0
    while index < len(lines) and (not lines[index].strip() or lines[index].lstrip().startswith("#")):
        index += 1
    return index


def closest_block(lines: list[str], search_lines: list[str]) -> list[str] | None:
    """The run of lines in the file most similar to the search text (None if nothing is close)."""
    size = max(1, len(search_lines))
    target = "\n".join(line.strip() for line in search_lines)
    best_ratio, best_start = 0.0, None
    for start in range(max(1, len(lines) - size + 1)):
        candidate = "\n".join(line.strip() for line in lines[start : start + size])
        matcher = difflib.SequenceMatcher(None, target, candidate, autojunk=False)
        if matcher.real_quick_ratio() <= best_ratio or matcher.quick_ratio() <= best_ratio:
            continue
        ratio = matcher.ratio()
        if ratio > best_ratio:
            best_ratio, best_start = ratio, start
    if best_start is None or best_ratio < 0.6:
        return None
    return [line.rstrip("\r\n") for line in lines[best_start : best_start + size]]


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
