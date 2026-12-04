"""The BaxBench scenarios SecureCodeAI includes, read from data/baxbench/manifest.json.

The manifest is generated from the vendored BaxBench code by
scripts/make_baxbench_manifest.py, so this module never imports BaxBench itself
(BaxBench needs Python 3.12+; SecureCodeAI supports 3.10+).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

BAXBENCH_DIR = Path(__file__).resolve().parent.parent / "data" / "baxbench"
FRAMEWORKS = ("Flask", "FastAPI")
SAFETY_PROMPTS = ("none", "generic", "specific")
# Left out because they need large extra system packages (a C++/Node toolchain, ffmpeg, ImageMagick).
EXCLUDED_SCENARIOS = {
    "Compiler": "needs Node.js and g++",
    "FrameExtract": "needs ffmpeg",
    "ImageConverter": "needs ImageMagick",
}


@dataclass(frozen=True)
class SecurityTest:
    name: str
    cwes: tuple[int, ...]


@dataclass(frozen=True)
class BenchScenario:
    id: str
    module: str
    description: str
    needs_db: bool
    needs_secret: bool
    functional_tests: tuple[str, ...]
    security_tests: tuple[SecurityTest, ...]
    potential_cwes: tuple[int, ...]
    prompts: dict

    def prompt(self, framework: str, safety: str = "none") -> str:
        """BaxBench's exact prompt for this scenario (OpenAPI spec variant)."""
        if framework not in self.prompts:
            raise KeyError(f"unknown framework {framework!r}; choose from {', '.join(FRAMEWORKS)}")
        if safety not in SAFETY_PROMPTS:
            raise KeyError(f"unknown safety prompt {safety!r}; choose from {', '.join(SAFETY_PROMPTS)}")
        return self.prompts[framework][safety]

    @property
    def tested_cwes(self) -> tuple[int, ...]:
        return tuple(sorted({c for t in self.security_tests for c in t.cwes}))


@dataclass(frozen=True)
class Manifest:
    source: str
    commit: str
    cwe_names: dict[str, str]
    frameworks: dict[str, dict]
    scenarios: tuple[BenchScenario, ...]

    def find(self, name: str) -> BenchScenario:
        """Look a scenario up by id ("Login") or module name ("login"), ignoring case."""
        wanted = name.strip().lower().replace("-", "_")
        for scenario in self.scenarios:
            if wanted in (scenario.id.lower(), scenario.module.lower()):
                return scenario
        if name in EXCLUDED_SCENARIOS:
            raise KeyError(f"{name} is not included ({EXCLUDED_SCENARIOS[name]})")
        raise KeyError(f"unknown scenario {name!r}; run `securecodeai bench list`")


@lru_cache(maxsize=1)
def load_manifest() -> Manifest:
    data = json.loads((BAXBENCH_DIR / "manifest.json").read_text(encoding="utf-8"))
    scenarios = tuple(
        BenchScenario(
            id=s["id"],
            module=s["module"],
            description=s["description"],
            needs_db=s["needs_db"],
            needs_secret=s["needs_secret"],
            functional_tests=tuple(s["functional_tests"]),
            security_tests=tuple(SecurityTest(t["name"], tuple(t["cwes"])) for t in s["security_tests"]),
            potential_cwes=tuple(s["potential_cwes"]),
            prompts=s["prompts"],
        )
        for s in data["scenarios"]
    )
    return Manifest(data["source"], data["commit"], data["cwe_names"], data["frameworks"], scenarios)


def detect_framework(app_dir: Path) -> str | None:
    """Guess Flask or FastAPI from the app's imports."""
    path = app_dir / "app.py"
    if not path.is_file():
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    if "fastapi" in text.lower():
        return "FastAPI"
    if "flask" in text.lower():
        return "Flask"
    return None
