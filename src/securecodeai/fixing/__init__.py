"""Phase 3: generate fixes and verify them independently.

* models.py     - attempts, gate results and the repair report
* generator.py  - fixers: the LLM fixer (code) and the dependency fixer (requirements)
* edits.py      - apply search/replace edits to a copy of the project; diffs
* sandbox.py    - run attack and "still works" checks (Docker, or locally for tests)
* gates.py      - the five verification gates
* pipeline.py   - the loop: propose -> apply -> gates -> retry with feedback
"""

from securecodeai.fixing.models import RepairReport, RepairStatus
from securecodeai.fixing.pipeline import Repairer, RepairOptions
from securecodeai.fixing.sandbox import DockerSandbox, LocalSandbox

__all__ = ["DockerSandbox", "LocalSandbox", "RepairOptions", "RepairReport", "RepairStatus", "Repairer"]
