"""Unpacking an uploaded ZIP project safely, so it can be scanned (never run).

A ZIP file is untrusted input. It can name files outside the folder ("../../x", "/etc/x",
"C:\\x"), contain links, or be a "zip bomb" that is tiny but unpacks to gigabytes. So:

* only regular files are written, and only under the target folder;
* sizes are counted while unpacking (the sizes a ZIP declares can lie), with limits per file,
  in total and on the number of files;
* only source and project files are kept (Python, requirements, configs, templates, docs);
  everything else, and folders like .git or virtual environments, is skipped and counted.
"""

from __future__ import annotations

import io
import stat
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

MAX_ZIP_BYTES = 5_000_000
MAX_FILES = 400
MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 20_000_000

KEEP_SUFFIXES = {
    ".py", ".pyi", ".txt", ".in", ".toml", ".cfg", ".ini", ".lock", ".json", ".yaml", ".yml",
    ".md", ".rst", ".html", ".htm", ".jinja", ".jinja2", ".j2", ".sql", ".sh",
}  # fmt: skip
KEEP_NAMES = {"Pipfile", "Dockerfile", "Procfile", "requirements", "setup.py", "setup.cfg", "pyproject.toml"}
SKIP_DIRS = {
    ".git", ".hg", ".svn", "__pycache__", ".venv", "venv", "env", "node_modules", ".mypy_cache",
    ".pytest_cache", ".ruff_cache", ".tox", "dist", "build", ".idea", ".vscode", "site-packages",
}  # fmt: skip


class UploadError(ValueError):
    """The upload can't be used; the message says why, in plain words."""


@dataclass
class Unpacked:
    files: list[str] = field(default_factory=list)  # POSIX paths relative to the folder
    skipped: int = 0  # files left out (not source, or in a skipped folder)
    total_bytes: int = 0


def _safe_name(raw: str) -> PurePosixPath | None:
    name = raw.replace("\\", "/")
    path = PurePosixPath(name)
    if not name or name.startswith("/") or (len(name) > 1 and name[1] == ":"):
        return None
    if any(part in ("", ".", "..") for part in path.parts):
        return None
    return path


def _wanted(path: PurePosixPath) -> bool:
    if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts[:-1]):
        return False
    name = path.name
    if name.startswith("."):  # .env and friends can hold secrets; they aren't needed to scan
        return False
    return name in KEEP_NAMES or name.startswith("requirements") or path.suffix.lower() in KEEP_SUFFIXES


def _strip_common_folder(names: list[PurePosixPath]) -> list[PurePosixPath]:
    """Most ZIPs wrap the project in one folder ("myapp/..."); drop it so paths read naturally."""
    if names and all(len(n.parts) > 1 for n in names):
        first = names[0].parts[0]
        if all(n.parts[0] == first for n in names):
            return [PurePosixPath(*n.parts[1:]) for n in names]
    return names


def unpack(data: bytes, target: Path) -> Unpacked:
    if len(data) > MAX_ZIP_BYTES:
        raise UploadError(f"That ZIP is larger than {MAX_ZIP_BYTES // 1_000_000} MB.")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile as exc:
        raise UploadError("That isn't a ZIP file (or it is damaged).") from exc

    out = Unpacked()
    chosen: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
    with archive:
        for info in archive.infolist():
            if info.is_dir():
                continue
            kind = stat.S_IFMT(info.external_attr >> 16)  # 0 when the ZIP doesn't say (a plain file)
            if kind and kind != stat.S_IFREG:  # symbolic links and other special entries
                out.skipped += 1
                continue
            if info.flag_bits & 0x1:
                raise UploadError("That ZIP is password-protected; upload an unprotected one.")
            path = _safe_name(info.filename)
            if path is None:
                raise UploadError(f"That ZIP names a file outside its folder ({info.filename!r}); it was refused.")
            if not _wanted(path):
                out.skipped += 1
                continue
            chosen.append((info, path))
        if len(chosen) > MAX_FILES:
            raise UploadError(f"That ZIP has more than {MAX_FILES} source files; upload a smaller project.")
        if not any(path.suffix == ".py" for _, path in chosen):
            raise UploadError("That ZIP has no Python files to scan.")

        names = _strip_common_folder([path for _, path in chosen])
        root = target.resolve()
        for (info, _), name in zip(chosen, names, strict=True):
            destination = (root / name).resolve()
            if root not in destination.parents:  # belt and braces after _safe_name
                raise UploadError(f"That ZIP names a file outside its folder ({info.filename!r}); it was refused.")
            written = 0
            destination.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info) as source, destination.open("wb") as sink:
                while chunk := source.read(64 * 1024):
                    written += len(chunk)
                    if written > MAX_FILE_BYTES:
                        raise UploadError(f"{name} unpacks to more than {MAX_FILE_BYTES // 1_000_000} MB.")
                    if out.total_bytes + written > MAX_TOTAL_BYTES:
                        raise UploadError(f"That ZIP unpacks to more than {MAX_TOTAL_BYTES // 1_000_000} MB.")
                    sink.write(chunk)
            out.total_bytes += written
            out.files.append(name.as_posix())
    out.files.sort()
    return out
