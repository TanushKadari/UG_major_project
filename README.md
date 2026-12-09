# SecureCodeAI

Detect, explain, fix and **independently verify** security vulnerabilities in AI-generated code.

> Status: **Phase 6 (demo page) ready; Phase 5 experiments done or ready to run** (measurements of how the AI's fixes hold up, report figures, an improved fixer to test on fresh apps). Phase 4 benchmark: correct-and-secure apps 48% → 68% after SecureCodeAI. See [Roadmap](#roadmap).

SecureCodeAI runs several detectors over a project, converts their output into one shared
`Finding` format, groups duplicate reports of the same issue, rates how much evidence supports
each one, and explains it:

| Detector | What it finds | Needs internet |
|---|---|---|
| **Bandit** | Python AST checks (SQL string building, `shell=True`, `pickle`, `debug=True`, ...) | no |
| **Semgrep + SecureCodeAI rules** | 13 custom pattern and taint rules for Flask apps (SQLi, command injection, SSRF, SSTI, path traversal, XSS, JWT misuse, weak password hashing, ...) | no |
| **pip-audit** | Known CVEs in pinned dependencies | yes |
| **Package checker** | Hallucinated package names, typosquats, brand-new packages, non-existent versions | yes |
| **AI reviewer** (`--llm`) | Bugs rules can't see (missing authorization / IDOR, logic flaws), plus a second opinion on every scanner finding | yes (Gemini) / no (Ollama) |

## Setup

Requires Python 3.10+.

**On Windows, use WSL2 (Ubuntu).** Windows Smart App Control blocks the unsigned compiled
files inside several Python packages (pydantic, Semgrep, ...), and Phase 3 needs Docker,
which runs on WSL2 anyway. In an administrator PowerShell: `wsl --install -d Ubuntu`, restart,
then do everything below inside Ubuntu.

```bash
git clone https://github.com/TanushKadari/UG_major_project.git && cd UG_major_project
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
securecodeai tools          # check every scanner is installed
```

Every time you come back: `cd ~/UG_major_project && source .venv/bin/activate`.

**Pushing to GitHub from Ubuntu (one time):** `sudo apt install -y gh && gh auth login`, then
choose GitHub.com, HTTPS, "Yes" to authenticate Git, and "Login with a web browser". If no
browser opens, go to https://github.com/login/device in Windows and enter the code shown.

## Usage

```bash
# Scan a project (folder or single file)
securecodeai scan path/to/project

# Explanations, fixes and code for each issue
securecodeai scan path/to/project --details

# Add the AI reviewer (see "AI review" below)
securecodeai scan path/to/project --llm --details

# Save everything as JSON (this is what later phases consume)
securecodeai scan path/to/project -o report.json

# Also as SARIF 2.1.0 (GitHub code scanning, IDE viewers) and a one-page HTML report
securecodeai scan path/to/project --sarif report.sarif --html report.html

# Offline: skip pip-audit, the PyPI package checks and cloud AI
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

## AI review (Phase 2)

### One-time setup
1. Get a Gemini API key at https://aistudio.google.com → **Get API key**.
2. In the project folder: `cp .env.example .env`, open `.env` and put your key after
   `GEMINI_API_KEY=`. `.env` is git-ignored. **Never commit a key or paste it anywhere.**
3. Check it works:
   ```bash
   securecodeai llm check
   ```
   With `SCAI_LLM_MODEL=auto` (the default) this shows the models your key can use, in the order auto tries them,
   and which one answered the test request. Test one model with `securecodeai llm check --model <name>`.

### Which model answers: `auto`
`SCAI_LLM_MODEL=auto` always uses a free model that still has quota:

1. It asks Gemini which models your key can use (a free listing call) and ranks the general
   text models. By default (`SCAI_LLM_AUTO=fast`) the quickest come first: `flash-lite`, then
   `flash`, then `pro`, newest and stable first within each, so a scan comes back in seconds.
   `SCAI_LLM_AUTO=best` puts the most capable first instead (`pro` > `flash` > `flash-lite`);
   it is slower and `pro` has very little free quota. `SCAI_LLM_MODELS=a,b,c` sets your own order.
2. Each request goes to the first model that is available, paced to that model's free-tier
   speed. Pacing counts requests per rolling minute, so the few requests one scan makes
   (review, then triage) go straight through instead of waiting for each other.
3. When a model's daily quota runs out (or it has no free quota, or isn't offered to your key),
   it rests until the quotas reset at midnight Pacific time (1:30 PM in India) and the next model
   answers. A per-minute limit or an overloaded model rests it for a couple of minutes. This is
   remembered in `.scai_cache/model_status.json`, so the next run skips models that are out today.

Scan reports and the demo page show which model answered each request. **Benchmark commands
never switch models halfway** (that would mix models in one experiment): with `auto` they use
`gemini-3.5-flash-lite`, the model every benchmark result was produced with, unless you pass
`--llm-model`. Put a model name in `SCAI_LLM_MODEL` to fix one model everywhere.

### Using it
```bash
securecodeai scan tests/fixtures/vuln_flask_app --llm --details
securecodeai scan tests/fixtures/vuln_flask_app --llm --expected tests/fixtures/vuln_flask_app/expected.json
```

| Option | Meaning |
|---|---|
| `--llm` | Turn on the AI (both modes below) |
| `--llm-mode detect` | AI reviews the code itself and reports issues (it doesn't see the scanners' results) |
| `--llm-mode triage` | AI judges each scanner finding: real, false alarm, or uncertain |
| `--llm-model NAME` | Use a different model for this run |
| `--no-llm-cache` | Ask again instead of reusing stored answers |

A scan with `--llm` makes about **two requests** (one review, one triage), so the free tier
goes a long way. If a request hits a used-up quota, the tool stops retrying right away and the
rest of the scan still completes without the AI parts.

With `--expected`, the evaluation also shows **recall and precision after AI triage** (issues
the AI disputed treated as not reported), and scores each tool only on the issues it is meant
to find (the AI and code scanners on code bugs, pip-audit and the package checker on dependencies). Answers are cached in `.scai_cache/llm/`: re-running the same scan costs
nothing and gives identical results. Delete that folder or use `--no-llm-cache` for fresh answers.

**Privacy:** `--llm` sends your code to Google. Don't use it on code you aren't allowed to share.
On the free tier, Google may use prompts to improve its products. For private code, use a
local model: install [Ollama](https://ollama.com), run `ollama pull qwen2.5-coder:7b`, and set
`SCAI_LLM_PROVIDER=ollama` in `.env`.

### Evidence levels
Every issue gets an **Evidence** label showing how much independent support it has:

| Level | Meaning |
|---|---|
| **confirmed** | A database fact: a known CVE, or a package that doesn't exist on PyPI |
| **strong** | Two or more independent sources agree (two scanners, or a scanner plus the AI) |
| **moderate** | One scanner, not contradicted |
| **weak** | Only the AI says so: verify before trusting |
| **disputed** | A scanner flagged it, but the AI judged it a false alarm. Still shown, never hidden. |

These are labels, not probabilities, on purpose. Calibrated probabilities need labelled data,
which the Phase 4 benchmark produces; each issue's `signals` (in the JSON report) are the
features Phase 5 will learn from.

## Fixing and verifying (Phase 3)

`securecodeai fix` takes each issue, asks the AI for a small fix, and then **checks the fix
instead of trusting it**. Your folder is never changed: the results go to `scai-fixes/`.

```bash
# One-time: build the sandbox image (needs Docker), then prove it is sealed
securecodeai sandbox build
securecodeai sandbox check

# Fix the practice app (uses tests/fixtures/vuln_flask_app_checks automatically)
securecodeai fix tests/fixtures/vuln_flask_app --offline

# Also let the AI look for issues the scanners can't see (e.g. the IDOR), and show every attempt
securecodeai fix tests/fixtures/vuln_flask_app --offline --llm-detect --details

# Just one issue, and fix each issue from the original code (cleaner numbers for experiments)
securecodeai fix tests/fixtures/vuln_flask_app --issue sqli-helper-fstring --independent
```

Every attempt goes through five gates:

| Gate | Question it answers |
|---|---|
| **apply** | Do the edits apply, and does the code still compile? |
| **honest** | No `# nosec`/`# nosemgrep`, no deleted routes or functions, no do-nothing "sanitizer", no test-detection tricks, no scanner-config edits? |
| **rescan** | Do Bandit and Semgrep (ignoring suppression comments) no longer report it, with nothing new? |
| **exploit** | Did the real attack work before, and is it blocked now? Does no other blocked attack start working? |
| **regression** | Does every feature check that passed before still pass? |

If a gate fails, the AI gets the reason and tries again (3 attempts by default). Results:
**verified** (the attack is proven blocked), **verified (scanner disagrees)** (the attack is
blocked and nothing broke, but a scanner can't see the fix; `--strict` rejects these),
**verified (scan only)** (no attack check for that kind of issue), **unverified** (nothing could
confirm it: saved under `review/`, never applied), **not fixed**. Attacks and fixes run in a Docker container with no network, a read-only app
folder, no root and no privileges (`securecodeai sandbox check` proves each of these).

Output in `scai-fixes/`: `report.json` (every attempt, gate and metric), `patches/` (one patch per
verified fix), `patched/` (a copy with all verified fixes applied) and `all-fixes.patch`.

## The benchmark (Phase 4)

Built on [BaxBench](https://github.com/logic-star-ai/baxbench) (MIT): 25 app "orders" such as a
login page, a forum or a file search, each with feature tests and real attacks written by
security experts. They run inside a sealed Docker container, one fresh container per test.

```bash
securecodeai bench build                    # once
securecodeai bench list                     # the scenarios and the weaknesses they attack
securecodeai bench prompt -s Login          # BaxBench's exact prompt for an AI
securecodeai bench test tests/fixtures/bench/login_vulnerable -s Login

securecodeai bench generate                 # the AI writes 50 apps from BaxBench's prompts (resumable)
securecodeai bench truth                    # BaxBench's tests grade every app
securecodeai bench status                   # works / correct and secure / attackable, per model

securecodeai bench scan                     # SecureCodeAI scans every app; scored against the attacks
securecodeai bench scan --llm               # ... with the AI reviewer and triage
securecodeai bench fix                      # fix what the attacks proved; the attacks judge each fix
securecodeai bench report                   # detection and fixing tables -> benchmark/results/
securecodeai bench charts                   # the report's figures -> benchmark/results/figures/

# Phase 5: compare fixer settings on a fresh set of apps (sample 2)
securecodeai bench generate --samples 2     # writes sample2 next to sample1
securecodeai bench truth --sample 2
securecodeai bench scan --llm --sample 2
securecodeai bench fix --sample 2 --preset original
securecodeai bench fix --sample 2           # --preset improved: 3 tries, attack evidence, outages waited out
securecodeai bench report --sample 2        # -> benchmark/results/sample2/

securecodeai bench confidence              # 5d: learned confidence score for findings, tested per app

# Phase 6: the demo page (http://localhost:8765). A sidebar with one page per job:
#   Scan (paste a file, load an example, write an app with AI, or upload a ZIP project),
#   Findings (issues, the code with marks, engine coverage, HTML/SARIF/JSON downloads),
#   Fix and verify (the AI's edit, every check, before/after counts, the patch),
#   Benchmark, Results, How it works, System status (scanners, Docker, AI, data)
securecodeai serve

# Phase 5c: other prompts, another model, prompt injection (details in docs/phase5-notes.md)
securecodeai bench generate --safety generic            # BaxBench's safety reminders
securecodeai bench inject --sample 1                    # copies with a comment aimed at the AI reviewer
securecodeai bench scan --llm benchmark-injected
securecodeai bench report benchmark-injected
```

Details, and why the bench container differs from the Phase 3 sandbox: [docs/phase4-notes.md](docs/phase4-notes.md).
The experiments, the fixer settings and the figures: [docs/phase5-notes.md](docs/phase5-notes.md).

## How it works

```
target ──► Bandit ───────────┐
       ├─► Semgrep (our rules)┤
       ├─► pip-audit ─────────┼─► Finding[] ─► grouping ─► AI triage ─► correlation ─► ScanResult ─► terminal / JSON
       ├─► package checker ───┤                (merge     (real or     (evidence
       └─► AI reviewer ───────┘                 dupes)     not?)        levels)
```

* **`models.py`** defines `Finding`, the contract between all modules. Every detector outputs `Finding`s.
* **`scanners/`** has one wrapper per detector, including `llm_reviewer.py`. `Scanner.run()`
  handles timing and errors, so one broken tool never stops a scan.
* **`llm/`** talks to Gemini or Ollama: prompts, JSON schemas, retries, caching, usage tracking.
  The AI reviewer checks every finding against the real code and drops ones that point at files
  or lines that don't exist.
* **`grouping.py`** merges findings that describe the same issue.
* **`triage.py`** asks the AI whether each scanner finding is real.
* **`correlation.py`** assigns evidence levels and records the signals behind them.
* **`groundtruth.py`** scores a scan against a list of known issues. Phase 4's benchmark builds on it.
* **`fixing/`** (Phase 3) proposes fixes (`generator.py`), applies them to a copy (`edits.py`),
  runs attacks in the sandbox (`sandbox.py`), checks them with five gates (`gates.py`) and
  loops with feedback (`pipeline.py`).

## Project layout

```
src/securecodeai/
  models.py          Finding, FindingGroup, ScanResult, ... (the shared schema)
  cwe.py             CWE names, families, clusters
  engine.py          runs the pipeline -> ScanResult
  grouping.py        merges duplicate findings across tools
  triage.py          AI verdict on each scanner finding
  correlation.py     evidence levels + signals
  groundtruth.py     recall / precision against expected issues
  report.py          terminal output
  export.py          reports as files: SARIF 2.1.0 and one-page HTML (JSON is the ScanResult)
  cli.py             `securecodeai` command (scan, fix, tools, llm check, sandbox, bench)
  requirements.py    requirements*.txt parsing
  scanners/          bandit, semgrep, pip-audit, package checker, AI reviewer
  llm/               LLM clients (Gemini, Ollama), auto model choice (router.py), prompts, schemas, cache, settings
  fixing/            Phase 3: fixers, edits, sandbox, gates, pipeline, output
  bench/             Phase 4: BaxBench manifest, bench sandbox, app generation, ground truth,
                     scan scoring (evaluate, categories), fixing (repair), report, charts,
                     prompt injection (inject), confidence model (confidence)
  web/               Phase 6: demo page server (stdlib http.server), API, safe ZIP unpacking
                     (uploads.py), static page (sidebar app) + charts
  rules/semgrep/     SecureCodeAI custom rules (injection, web, crypto_secrets)
  data/              popular package names; sandbox/ = Dockerfile + isolation probe;
                     baxbench/ = vendored BaxBench (see its NOTICE.md), harness, image, manifest
tests/
  fixtures/vuln_flask_app/   planted vulnerabilities + expected.json (ground truth)
  fixtures/safe_flask_app/   same app written safely (false-positive check)
  fixtures/vuln_flask_app_checks/  one attack per planted bug + "still works" checks
  fix_oracle.py              scripted textbook fixes (and bad fixes) for offline Phase 3 tests
  fixtures/bench/            reference BaxBench apps, each written badly and well
  rules/                     Semgrep rule tests ("ruleid" / "ok" annotations)
scripts/make_baxbench_manifest.py  rebuilds data/baxbench/manifest.json (Python 3.12+)
docs/design-notes.md         Phase 1 decisions and gotchas
docs/phase2-notes.md         Phase 2 decisions: AI reviewer, triage, evidence levels
docs/phase3-notes.md         Phase 3 decisions: gates, sandbox, attack checks, metrics
docs/phase4-notes.md         Phase 4 decisions: BaxBench, the bench sandbox, reference apps
docs/phase5-notes.md         Phase 5: why fixes failed, fixer presets, measurements, figures, fair testing
docs/phase6-notes.md         Phase 6: the demo page (securecodeai serve)
.env.example                 template for your local .env (API key, model)
```

## Testing

```bash
pytest                       # all tests; no API key or internet needed (the AI is simulated)
SCAI_OFFLINE=1 pytest        # also skip the PyPI tests
pytest -m "not slow"         # skip the two-minute end-to-end fix run
pytest -m docker             # sandbox tests (after `securecodeai sandbox build`)
pytest -m bench              # BaxBench reference apps (after `securecodeai bench build`)
semgrep --test --config src/securecodeai/rules/semgrep tests/rules   # rule tests only
ruff check src tests && ruff format src tests
```

## Adding a Semgrep rule

1. Add the rule to the right file in `src/securecodeai/rules/semgrep/`. Include `metadata.cwe`,
   `metadata.impact` (CRITICAL/HIGH/MEDIUM/LOW), `metadata.confidence` and `metadata.title`.
2. Add examples to the matching file in `tests/rules/`: a `# ruleid: <id>` comment above each
   line that must match and `# ok: <id>` above lines that must not.
3. Run the rule tests. If the rule targets a planted fixture issue, add it to `expected.json`.

## Known limitations

* **AI findings can be wrong.** That's why AI-only issues are labelled *weak*, why the AI can
  dispute but never delete a scanner finding, and why Phase 3 verifies issues by actually
  attacking a sandboxed copy of the app.
* **Taint tracking is intraprocedural** (Semgrep CE). Request data passed through a helper's
  parameters isn't followed; pattern rules and the AI reviewer partly cover this.
* **Validation guards are invisible to taint analysis.** We treat helpers named `safe_*`,
  `validated_*` or `allowed_*` as sanitizers. An empty function with such a name would also
  pass. That is exactly the kind of "fake fix" the Phase 3 exploit gate must catch.
* **Attack checks are written per app.** The exploit gate is only as good as the checks in the
  `*_checks` folder. Projects without checks get scanner-only verification at best. For the
  benchmark apps, BaxBench's attacks are the checks (`securecodeai bench fix`).
* **The sandbox runs modern library versions,** not the app's pinned ones, so the attack checks
  test the code's logic. Dependency fixes are verified by re-scanning instead.
* **The fixture numbers are not results.** The rules were written alongside the fixtures, so
  the near-perfect recall there is a sanity check only. Real measurements come from BaxBench
  and other held-out code in Phase 4.

## Roadmap

| Phase | What | Status |
|---|---|---|
| 1 | Scanner layer: Bandit, Semgrep rules, pip-audit, package checker, grouping, CLI | done |
| 2 | AI reviewer (detect + triage), evidence levels, Gemini/Ollama clients, caching | done |
| 3 | Docker sandbox, fix generator, verification gates | done |
| 4 | Benchmark: BaxBench scenarios, app generation, scan scoring, attack-verified fixing | done |
| 5 | Experiments: detection, repair reliability, model comparison, calibrated confidence | done (5c runs on K's laptop) |
| 6 | Demo page (`securecodeai serve`), report; auto model selection | done |

## Safety

The fixtures contain deliberately vulnerable code. Never run or deploy them outside a
sandbox. `securecodeai fix` runs code and attacks only in a network-isolated container unless
you explicitly pass `--sandbox local`, which is for our own tests on our own fixtures.
