"""One-time correction for benchmark results saved by SecureCodeAI v0.4.0a3.

v0.4.0a3 reused one AI client for every app and saved the client's running total as each
app's AI usage, so the 50th app showed the requests of all 50 (and `bench report` added
the totals up). This turns those running totals back into each app's own numbers.

It only touches files without the "per-app" marker that v0.4.0a4 writes, so running it
twice changes nothing. Apps are taken in the order the benchmark processes them; when a
total goes down, a new run (a new client) started there.

    python scripts/fix_ai_counts.py benchmark
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

COUNTERS = ("requests", "cache_hits", "prompt_tokens", "output_tokens", "failures", "dropped_findings")


def app_folders(root: Path) -> list[Path]:
    return [p.parent for p in sorted(root.rglob("meta.json"))]


def read(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def write(path: Path, data: dict) -> None:
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def fix_chain(pairs: list[tuple[Path, Path | None]], key: str = "ai_requests") -> int:
    """pairs: (summary file with `key`, file with an "llm" usage block or None), in run order."""
    fixed = 0
    previous: dict[str, int] = {}
    for summary_path, usage_path in pairs:
        summary = read(summary_path)
        usage_file = read(usage_path) if usage_path else None
        usage = (usage_file or {}).get("llm") or {}
        total = {name: usage.get(name, 0) or 0 for name in COUNTERS}
        if not usage:
            total["requests"] = summary.get(key) or 0
        if total["requests"] < previous.get("requests", 0):
            previous = {}  # a new run started here
        own = {name: total[name] - previous.get(name, 0) for name in COUNTERS}
        previous = total
        summary[key] = own["requests"]
        summary["ai_cached"] = own["cache_hits"]
        summary["ai_count"] = "per-app"
        write(summary_path, summary)
        if usage_file and usage_file.get("llm"):
            usage_file["llm"].update(own)
            write(usage_path, usage_file)
        fixed += 1
    return fixed


def main(root: Path) -> None:
    folders = app_folders(root)
    scans = []
    for folder in folders:
        detection = read(folder / "detection.json")
        if detection and detection.get("ai_count") != "per-app" and detection.get("mode") == "scanners+ai":
            scans.append((folder / "detection.json", folder / "scan.json"))
    print(f"scan results corrected: {fix_chain(scans)}")
    for repair_dir in sorted({p.name for f in folders for p in f.glob("repair-*") if p.is_dir()}):
        chain = []
        for folder in folders:
            summary = read(folder / repair_dir / "summary.json")
            if summary and summary.get("ai_count") != "per-app" and summary.get("status") == "attempted":
                chain.append((folder / repair_dir / "summary.json", folder / repair_dir / "report.json"))
        print(f"{repair_dir} results corrected: {fix_chain(chain)}")
    print("Done. Now run: securecodeai bench report")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "benchmark"))
