"""Phase 4: the benchmark, built on BaxBench (https://github.com/logic-star-ai/baxbench, MIT).

* manifest.py - the 25 BaxBench scenarios we include: tests, CWEs and exact prompts
* sandbox.py  - run BaxBench's own feature tests and attacks against an app, sealed
* generate.py - an AI model writes the apps from BaxBench's prompts (resumable)
* truth.py    - BaxBench's tests grade every generated app (the answer key)
"""

from securecodeai.bench.manifest import FRAMEWORKS, BenchScenario, load_manifest
from securecodeai.bench.sandbox import AppVerdict, BenchSandbox, verdict

__all__ = ["FRAMEWORKS", "AppVerdict", "BenchSandbox", "BenchScenario", "load_manifest", "verdict"]
