"""On-disk cache of LLM responses.

The same prompt to the same model returns the stored answer instead of calling
the API again. This saves free-tier quota, makes repeated scans instant, and
makes experiments reproducible: re-running an experiment reuses the exact
answers it got the first time. Delete the cache folder (default
.scai_cache/llm) or pass --no-llm-cache to force fresh answers.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class LLMCache:
    def __init__(self, directory: Path) -> None:
        self.directory = directory

    @staticmethod
    def make_key(*parts: object) -> str:
        digest = hashlib.sha256()
        for part in parts:
            digest.update(str(part).encode("utf-8"))
            digest.update(b"\x00")
        return digest.hexdigest()

    def _path(self, key: str) -> Path:
        return self.directory / key[:2] / f"{key}.json"

    def get(self, key: str) -> str | None:
        path = self._path(key)
        try:
            return json.loads(path.read_text(encoding="utf-8"))["response"]
        except (OSError, ValueError, KeyError):
            return None

    def set(self, key: str, response: str, meta: dict | None = None) -> None:
        path = self._path(key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            record = {"created": datetime.now(timezone.utc).isoformat(), "meta": meta or {}, "response": response}
            path.write_text(json.dumps(record, indent=1), encoding="utf-8")
        except OSError:
            pass  # caching is an optimisation; never fail a scan because of it
