"""Uploaded ZIP projects are unpacked safely (web/uploads.py) and only scanned."""

from __future__ import annotations

import io
import stat
import zipfile

import pytest

from securecodeai.web import uploads
from securecodeai.web.uploads import UploadError, unpack


def make_zip(entries: dict[str, bytes], links: dict[str, str] | None = None) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
        for name, target in (links or {}).items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            archive.writestr(info, target)
    return buffer.getvalue()


def test_keeps_source_files_and_drops_the_wrapping_folder(tmp_path):
    data = make_zip(
        {
            "shop/app.py": b"print(1)\n",
            "shop/pkg/db.py": b"x = 1\n",
            "shop/requirements.txt": b"flask==3.1.0\n",
            "shop/.env": b"SECRET=1\n",
            "shop/.git/config": b"[core]\n",
            "shop/venv/lib/site.py": b"",
            "shop/logo.png": b"\x89PNG",
        }
    )
    out = unpack(data, tmp_path)
    assert out.files == ["app.py", "pkg/db.py", "requirements.txt"]
    assert out.skipped == 4
    assert (tmp_path / "pkg" / "db.py").read_text() == "x = 1\n"
    assert not (tmp_path / ".env").exists()


@pytest.mark.parametrize("bad", ["../evil.py", "/etc/evil.py", "C:/evil.py", "a/../../evil.py", "..\\evil.py"])
def test_refuses_names_outside_the_folder(tmp_path, bad):
    with pytest.raises(UploadError, match="outside its folder"):
        unpack(make_zip({"app.py": b"", bad: b"x"}), tmp_path / "in")
    assert not (tmp_path / "evil.py").exists()


def test_links_are_never_followed(tmp_path):
    out = unpack(make_zip({"app.py": b"x = 1\n"}, links={"secret.py": "/etc/passwd"}), tmp_path)
    assert out.files == ["app.py"] and out.skipped == 1
    assert not (tmp_path / "secret.py").exists()


def test_zip_bombs_are_stopped_while_unpacking(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_FILE_BYTES", 10_000)
    bomb = make_zip({"app.py": b"a" * 200_000})  # compresses to a few hundred bytes
    assert len(bomb) < 5_000
    with pytest.raises(UploadError, match="unpacks to more than"):
        unpack(bomb, tmp_path)


def test_total_size_and_file_count_are_limited(tmp_path, monkeypatch):
    monkeypatch.setattr(uploads, "MAX_TOTAL_BYTES", 1_000)
    with pytest.raises(UploadError, match="unpacks to more than"):
        unpack(make_zip({f"m{i}.py": b"#" * 400 for i in range(5)}), tmp_path / "a")
    monkeypatch.setattr(uploads, "MAX_FILES", 3)
    with pytest.raises(UploadError, match="more than 3"):
        unpack(make_zip({f"m{i}.py": b"" for i in range(5)}), tmp_path / "b")


def test_plain_mistakes_get_plain_messages(tmp_path):
    with pytest.raises(UploadError, match="isn't a ZIP"):
        unpack(b"not a zip", tmp_path)
    with pytest.raises(UploadError, match="no Python files"):
        unpack(make_zip({"README.md": b"hi"}), tmp_path)
    with pytest.raises(UploadError, match="larger than"):
        unpack(b"x" * (uploads.MAX_ZIP_BYTES + 1), tmp_path)
