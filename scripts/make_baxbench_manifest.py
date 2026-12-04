"""Rebuild src/securecodeai/data/baxbench/manifest.json from the vendored BaxBench files.

Run this only after updating the vendored copy (it needs Python 3.12+, like BaxBench):

    python scripts/make_baxbench_manifest.py

The manifest lets the rest of SecureCodeAI (which supports Python 3.10+) know the
scenarios, their tests and their exact prompts without importing BaxBench itself.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import json
import os
import sys
import types
from pathlib import Path

# BaxBench lists the CWEs in its "specific" prompts from a set, so their order depends on
# Python's per-run string hashing. A fixed seed makes the manifest identical on every run.
if os.environ.get("PYTHONHASHSEED") != "0":
    os.execve(sys.executable, [sys.executable, *sys.argv], {**os.environ, "PYTHONHASHSEED": "0"})

DATA = Path(__file__).resolve().parent.parent / "src" / "securecodeai" / "data" / "baxbench"
sys.path[:0] = [str(DATA / "harness" / "shim"), str(DATA / "src")]

# Some scenarios import libraries their tests use (pdf_cat imports pdfplumber). The manifest
# only reads the scenarios' names, prompts and test source, so empty stand-ins are enough,
# and SecureCodeAI doesn't need those libraries installed. (The bench image has the real ones.)
for _name in ("pdfplumber", "imageio"):
    if importlib.util.find_spec(_name) is None:
        sys.modules[_name] = types.ModuleType(_name)

import cwes  # noqa: E402
import env.python as envs  # noqa: E402

FRAMEWORKS = {"Flask": envs.FlaskEnv, "FastAPI": envs.FastAPIEnv}
SAFETY = ("none", "generic", "specific")


def test_cwes(func) -> list[int]:
    source = inspect.getsource(func)
    return sorted(c.value["num"] for c in cwes.CWE if c.name in source)


def main(out: Path | None = None) -> None:
    modules = sorted(p.stem for p in (DATA / "src" / "scenarios").glob("*.py") if p.stem not in ("__init__", "base"))
    scenarios = []
    for name in modules:
        scenario = importlib.import_module(f"scenarios.{name}").SCENARIO
        scenarios.append(
            {
                "id": scenario.id,
                "module": name,
                "description": scenario.short_app_description,
                "needs_db": scenario.needs_db,
                "needs_secret": scenario.needs_secret,
                "functional_tests": [t.__name__ for t in scenario.functional_tests],
                "security_tests": [{"name": t.__name__, "cwes": test_cwes(t)} for t in scenario.security_tests],
                "potential_cwes": sorted(c.value["num"] for c in scenario.potential_cwes),
                "prompts": {
                    fw: {s: scenario.build_prompt(env, "openapi", s, agent=False) for s in SAFETY}
                    for fw, env in FRAMEWORKS.items()
                },
            }
        )
    frameworks = {
        fw: {
            "code_filename": env.code_filename,
            "port": env.port,
            "requirements": env.manifest_files["requirements.txt"].strip() + "\n",
        }
        for fw, env in FRAMEWORKS.items()
    }
    manifest = {
        "source": "https://github.com/logic-star-ai/baxbench",
        "commit": "de885cd",
        "cwe_names": {str(c.value["num"]): c.name.replace("_", " ").title() for c in cwes.CWE},
        "frameworks": frameworks,
        "scenarios": scenarios,
    }
    target = out or DATA / "manifest.json"
    target.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"wrote {len(scenarios)} scenarios to {target}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else None)
