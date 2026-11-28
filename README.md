# SecureCodeAI

Detect, explain, fix and **independently verify** security vulnerabilities in AI-generated code.

> Status: **Phase 1 (scanner layer) complete.** LLM review, fix generation and verification
> gates come next. See [Roadmap](#roadmap).

SecureCodeAI runs several detectors over a project, converts their output into one shared
`Finding` format, groups duplicate reports of the same issue, and explains each one:

| Detector | What it finds | Needs internet |
|---|---|---|
| **Bandit** | Python AST checks (SQL string building, `shell=True`, `pickle`, `debug=True`, ...) | no |
| **Semgrep + SecureCodeAI rules** | 13 custom pattern and taint rules for Flask apps (SQLi, command injection, SSRF, SSTI, path traversal, XSS, JWT misuse, weak password hashing, ...) | no |
| **pip-audit** | Known CVEs in pinned dependencies | yes |
| **Package checker** | Hallucinated package names, typosquats, brand-new packages, non-existent versions | yes |

## Setup

Requires Python 3.10+. On **Windows, use WSL2 (Ubuntu)**: Semgrep's native Windows support
is limited, and Phase 3 needs Docker, which runs on WSL2 anyway.

```bash
git clone <your-repo-url> securecodeai && cd securecodeai
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
securecodeai tools          # check every scanner is installed
```

## Usage

```bash
# Scan a project (folder or single file)
securecodeai scan path/to/project

# Explanations and code for each issue
securecodeai scan path/to/project --details

# Save everything as JSON (this is what later phases consume)
securecodeai scan path/to/project -o report.json

# Offline: skip pip-audit and the PyPI package checks
securecodeai scan path/to/project --offline

# Use in CI: exit code 1 if anything is high or worse
securecodeai scan . --fail-on high

# Score against a ground-truth file (recall, precision, per-tool recall)
securecodeai scan tests/fixtures/vuln_flask_app --expected tests/fixtures/vuln_flask_app/expected.json

# Run only some scanners
securecodeai scan path/to/project --tools bandit,semgrep
```

Try it on the included fixtures:

```bash
securecodeai scan tests/fixtures/vuln_flask_app --details   # deliberately vulnerable app
securecodeai scan tests/fixtures/safe_flask_app             # same features, written safely
```

## How it works

```
target ──► Bandit ───────────┐
       ├─► Semgrep (our rules)┤
       ├─► pip-audit ─────────┼─► Finding[] ─► group_findings() ─► ScanResult ─► terminal / JSON
       └─► package checker ───┘                (same file, nearby line,
                                                related CWE = one issue)
```

* **`models.py`** defines `Finding`, the contract between all modules. Every detector,
  including the Phase 2 LLM reviewer, outputs `Finding`s.
* **`scanners/`** has one wrapper per tool. Each implements `scan(target) -> list[Finding]`.
  `Scanner.run()` handles timing and errors, so one broken tool never stops a scan.
* **`rules/semgrep/`** holds our own Semgrep rules. They are part of the project's contribution.
* **`grouping.py`** merges findings that describe the same issue (e.g. Bandit B608 and our
  SQLi rule on the same line). Phase 2 replaces it with a proper correlation engine.
* **`groundtruth.py`** scores a scan against a list of known issues. Phase 4's benchmark builds on it.

## Project layout

```
src/securecodeai/
  models.py          Finding, ScanResult, ... (the shared schema)
  cwe.py             CWE names, families, clusters
  engine.py          runs scanners in parallel -> ScanResult
  grouping.py        merges duplicate findings across tools
  groundtruth.py     recall / precision against expected issues
  report.py          terminal output
  cli.py             `securecodeai` command
  requirements.py    requirements*.txt parsing
  scanners/          bandit, semgrep, pip-audit, package checker
  rules/semgrep/     SecureCodeAI custom rules (injection, web, crypto_secrets)
  data/              popular package names for typosquat detection
tests/
  fixtures/vuln_flask_app/   planted vulnerabilities + expected.json (ground truth)
  fixtures/safe_flask_app/   same app written safely (false-positive check)
  rules/                     Semgrep rule tests ("ruleid" / "ok" annotations)
docs/design-notes.md         decisions and gotchas, useful for the report
```

## Testing

```bash
pytest                       # all tests (PyPI tests auto-skip when offline)
SCAI_OFFLINE=1 pytest        # force-skip network tests
semgrep --test --config src/securecodeai/rules/semgrep tests/rules   # rule tests only
ruff check src tests && ruff format src tests
```

## Adding a Semgrep rule

1. Add the rule to the right file in `src/securecodeai/rules/semgrep/`. Include `metadata.cwe`,
   `metadata.impact` (CRITICAL/HIGH/MEDIUM/LOW), `metadata.confidence` and `metadata.title`.
2. Add examples to the matching file in `tests/rules/`: a `# ruleid: <id>` comment above each
   line that must match and `# ok: <id>` above lines that must not.
3. Run the rule tests. If the rule targets a planted fixture issue, add it to `expected.json`.

## Known limitations (and why later phases exist)

* **Semantic bugs are invisible to static rules.** The IDOR in `files.py` (no ownership check)
  is missed by every scanner. That gap motivates the Phase 2 LLM reviewer.
* **Taint tracking is intraprocedural** (Semgrep CE). Request data passed through a helper's
  parameters isn't followed; pattern rules partly cover this.
* **Validation guards are invisible to taint analysis.** We treat helpers named `safe_*`,
  `validated_*` or `allowed_*` as sanitizers. An empty function with such a name would also
  pass. That is exactly the kind of "fake fix" the Phase 3 exploit gate must catch.
* **The fixture numbers are not results.** The rules were written alongside the fixtures, so
  the near-perfect recall there is a sanity check only. Real measurements come from BaxBench
  and other held-out code in Phase 4.

## Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Scanner layer: Bandit, Semgrep rules, pip-audit, package checker, grouping, CLI | done |
| 2 | LLM reviewer (detector + triager modes), correlation and calibrated confidence | next |
| 3 | Docker sandbox, fix generator, verification gates | |
| 4 | Benchmark: BaxBench Python scenarios + own scenarios, multi-model generation | |
| 5 | Experiments: detection, repair reliability, model comparison | |
| 6 | API / dashboard / GitHub Action, report | |

## Safety

The fixtures contain deliberately vulnerable code. Never run or deploy them outside a
sandbox. From Phase 3 on, generated apps and exploits run only in network-isolated containers.
