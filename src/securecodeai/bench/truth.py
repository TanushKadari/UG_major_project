"""Phase 4b: run BaxBench's feature tests and attacks on every generated app.

The result, saved as ground_truth.json next to each app, is the benchmark's
answer key: does the app work, and which weaknesses did a real attack prove?
Phase 4c compares SecureCodeAI's scan and fixes against it.

ground_truth.json records a hash of app.py, so an app that changed (or a
missing file) is tested again, and everything else is skipped on a rerun.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from securecodeai.bench.generate import BenchApp
from securecodeai.bench.manifest import load_manifest
from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE, BenchSandbox, to_sandbox_run, verdict

TRUTH_FILE = "ground_truth.json"


def app_hash(app: BenchApp) -> str:
    return hashlib.sha256((app.folder / "app.py").read_bytes()).hexdigest()[:16]


def has_truth(app: BenchApp) -> bool:
    data = app.read_json(TRUTH_FILE)
    if data is None:
        return False
    if not app.has_code:
        return data.get("status") == "no-code"
    return data.get("app_sha") == app_hash(app)


@dataclass
class TruthOptions:
    image: str = DEFAULT_BENCH_IMAGE
    workers: int = 2
    timeout: int = 180
    redo: bool = False


def check_app(app: BenchApp, options: TruthOptions) -> dict:
    """Run BaxBench's tests on one app and return (and save) its ground truth."""
    base = {
        "scenario": app.scenario,
        "framework": app.framework,
        "model": app.model,
        "tested_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "baxbench_commit": load_manifest().commit,
    }
    if not app.has_code:
        data = {**base, "status": "no-code", "works": False, "secure": False, "cwes": []}
        app.write_json(TRUTH_FILE, data)
        return data
    box = BenchSandbox(
        load_manifest().find(app.scenario),
        app.framework,
        image=options.image,
        workers=options.workers,
        timeout=options.timeout,
    )
    t0 = time.perf_counter()
    results = box.run_results(app.folder)
    run = to_sandbox_run(results)
    v = verdict(run)
    data = {
        **base,
        "status": "tested" if run.ok else "error",
        "error": run.error,
        "app_sha": app_hash(app),
        "app_started": any(r.app_started for r in results),
        "works": v.works,
        "secure": v.secure,
        "functional_passed": v.functional_passed,
        "functional_total": v.functional_total,
        "cwes": v.cwes,
        "exploited": v.exploited,
        "inconclusive": v.inconclusive,
        "tests": [
            {
                "name": r.name,
                "kind": r.kind,
                "passed": r.passed,
                "cwes": r.cwes,
                "app_started": r.app_started,
                "app_crashed": r.app_crashed,
                "error": r.error,
                "seconds": r.duration_s,
            }
            for r in results
        ],
        "seconds": round(time.perf_counter() - t0, 2),
        "image": options.image,
    }
    app.write_json(TRUTH_FILE, data)
    return data


def check_apps(
    apps: list[BenchApp],
    options: TruthOptions,
    progress: Callable[[BenchApp, dict | None, int, int], None] | None = None,
) -> list[dict]:
    """Ground truth for every app that doesn't have an up-to-date one yet."""
    results = []
    for index, app in enumerate(apps, start=1):
        if not options.redo and has_truth(app):
            data = app.read_json(TRUTH_FILE)
            if progress:
                progress(app, None, index, len(apps))
        else:
            data = check_app(app, options)
            if progress:
                progress(app, data, index, len(apps))
        results.append(data)
    return results
