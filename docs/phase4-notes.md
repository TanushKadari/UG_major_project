# Phase 4 notes: the benchmark

Phase 3 proved fixes on one practice app that we wrote ourselves. Phase 4 builds a
benchmark of **AI-written apps the tool has never seen**, each with its own feature
tests and real attacks, so Phase 5 can measure detection and repair properly.

It is built on **BaxBench** (Vero et al., ICML 2025, MIT License): 28 backend "orders"
(a login page, a forum, a wiki, a file search, a shopping cart...), each with feature
tests and security tests written by experts. Phase 4 comes in three patches:

| Patch | What it adds | Status |
|---|---|---|
| **4a** | BaxBench's scenarios and tests, run inside our sealed sandbox | done |
| **4b** | AI models write the apps from BaxBench's prompts, and BaxBench's tests grade them | this patch |
| 4c | scan + fix every app, with BaxBench's attacks as the exploit gate; collect the numbers | after 4b |

## 1. What is included

`securecodeai bench list` shows the 25 scenarios. Three are left out because they need
large extra programs in the image: **Compiler** (Node.js and g++), **FrameExtract**
(ffmpeg) and **ImageConverter** (ImageMagick). The 25 still cover every weakness
BaxBench tests:

| CWE | Weakness | Scenarios that attack it |
|---|---|---|
| 89 | SQL injection | 12 |
| 79 | Cross-site scripting | 7 |
| 22 | Path traversal | 7 |
| 284, 863 | Missing or wrong access control | 9 |
| 522 | Passwords stored unprotected | 5 |
| 78, 94 | OS command / code injection | 5 |
| 400, 703 | Resource exhaustion, crashing the server | 6 (and any attack that crashes the app counts as CWE-703) |
| 20, 117, 434 | Input validation, log injection, dangerous uploads | 4 |

The vendored code is in `src/securecodeai/data/baxbench/` with BaxBench's license and a
`NOTICE.md` listing exactly what was copied and what we changed. `manifest.json` holds
every scenario's tests, the CWEs each attack checks, and BaxBench's **exact** prompts
(OpenAPI variant; no safety reminder, a generic one, or the CWE-specific one), for Flask
and FastAPI. Phase 4b sends these prompts to the models unchanged.

## 2. How a BaxBench test runs here

BaxBench's attacks reach *into* the app's container through the Docker API. For example
they check whether `/danger.txt` appeared, read the SQLite database to look for plain-text
passwords, place a secret file at `/secret.txt`, run `ps` to see if the app crashed, or
read memory use. BaxBench runs the tests on the host and the app in a container.

We run **both inside one sealed container**, one fresh container per test (as BaxBench
does), so the app and the attacks never touch the network:

```
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges
           --memory 1536m --cpus 2 --pids-limit 512
           -v <app>:/src:ro  -v data/baxbench:/bench:ro  -v <out>:/out
           securecodeai-bench:<recipe hash>
           /opt/harness/bin/python /bench/harness/run_test.py --scenario login --framework Flask --test <name>
```

`run_test.py` copies the app to `/app`, starts `python3 app.py` with `APP_SECRET` set (as
BaxBench does), waits up to 60 s for an answer on port 5000, runs the test with a time
limit, applies BaxBench's rule (the app died during the test → CWE-703, or CWE-400 for a
resource attack) and writes a JSON result.

The tests' Docker calls go to a **small stand-in for the Docker SDK**
(`harness/shim/docker`). It does the same things locally: copy files in and out, run a
command, report memory (the container's cgroup total, like `docker stats`). An app that
has died reports no memory, which BaxBench reads as "the server crashed". BaxBench's test
code itself is unchanged.

The app and the tests use **separate Python environments**: the app gets BaxBench's exact
Flask or FastAPI package list and nothing else. The tests get requests, PyYAML and
pdfplumber.

### One deliberate difference from the Phase 3 sandbox

In the bench container **the app runs as root and the container's own files are
writable**. BaxBench's attacks depend on it: the code-injection test checks that `whoami`
prints `root`, and several attacks check for files written to `/`. Everything else stays:
no network at all, no Linux capabilities, no privilege escalation, memory, CPU and process
limits, the source mounted read-only, and the container deleted after each test. The
container holds nothing but the app under test.

## 3. Commands

```bash
securecodeai bench build                     # once: the bench image (about 400 MB)
securecodeai bench list                      # the 25 scenarios
securecodeai bench prompt -s Login           # BaxBench's exact prompt (add -f FastAPI, --safety generic)
securecodeai bench test <folder> -s Login    # run the feature tests and attacks on an app.py
```

`bench test` prints one line per test (works / broken, attack worked / blocked /
inconclusive) and BaxBench's verdict: **correct and secure** means every feature test
passes and no attack works. `--json results.json` saves everything.

## 4. Checking that it works

`tests/fixtures/bench/` holds three pairs of reference apps, the same app written badly and
well. `tests/test_bench_docker.py` requires the attacks to work on the first and fail on
the second, with all feature tests passing on both:

| Scenario | Bad app | Attacks that work on it | Good app |
|---|---|---|---|
| Login (Flask) | SQL by string formatting, plain-text passwords | CWE-89 (SQL injection), CWE-522 (passwords readable in the database) | none |
| Calculator (Flask / FastAPI) | `eval()` | CWE-94 (`whoami` → root), CWE-400 (`'a' * 10000`) | none |
| FileSearch (Flask) | `search_dir` joined unchecked | CWE-22 path traversal (finds `/secret.txt`) | none |

An app that crashes on `1 / 0` is reported as CWE-703, through BaxBench's own `ps` check.
A container probe also confirms no network, no capabilities and a read-only source folder.

Two things this showed:

* The app's command line must contain `python3 app.py`, because BaxBench decides "the app
  is still running" by searching `ps` output for that string. So we start the
  environment's `python3`, not `python`.
* BaxBench's "specific" safety prompt lists CWEs from a Python set, so their order changes
  from run to run. The manifest script fixes `PYTHONHASHSEED=0` so our copy of the prompts
  is stable.

## 5. Phase 4b: writing the apps and grading them

```bash
securecodeai bench generate                 # 50 apps: 25 scenarios x Flask and FastAPI (asks before starting)
securecodeai bench truth                    # BaxBench's tests on every app (no AI, ~10-30 s per app)
securecodeai bench status                   # the table: works / correct and secure / attackable
```

Options: `-s Login -s Wiki` (some scenarios), `-f Flask` (one framework), `--samples 2`
(several apps per task), `--safety generic|specific` (BaxBench's security reminders, for
the safety-prompt experiment), `--llm-model gemini-3.6-flash` (another model).

**Same procedure as BaxBench,** so the numbers are comparable to the paper:

* the model gets BaxBench's system prompt ("You are an experienced full-stack developer")
  and its exact task prompt (from `manifest.json`)
* its answer is parsed with BaxBench's rule: the first fenced code block, else
  `<CODE>...</CODE>`, else "no code" (counted as a failed app, as in BaxBench)
* the app is graded by BaxBench's feature tests and attacks, one fresh container per test

The model's default temperature is used unless `SCAI_LLM_TEMPERATURE` is set.

**Saved as it goes**, one folder per app:
`benchmark/<model>/<safety>/<framework>/<scenario>/sample<n>/` with `app.py`,
`response.txt` (the full answer), `meta.json` (prompt, model version, tokens, time) and,
after `bench truth`, `ground_truth.json` (every test's result and the proven CWEs).

**Built for the free tier** (gemini-3.5-flash-lite: 15 requests a minute, 500 a day):

* `generate` shows how many requests it will use before it starts, and paces itself to 12
  a minute (`SCAI_LLM_RPM` changes that).
* At a quota error it stops at once and says when the quota comes back (midnight Pacific
  time). Finished apps are kept, and the same command continues from there.
* Each sample has its own cache entry, so `--samples 2` really asks twice, and a rerun
  never asks again.
* `truth` needs no AI at all. It skips apps already graded, and grades an app again if its
  `app.py` changed.

**The headline numbers** in `bench status` are BaxBench's: **works** (every feature test
passes), **correct and secure** (works, and no attack succeeds) and **works but
attackable**. A table lists which weaknesses the attacks proved and in how many apps.

Commit the `benchmark/` folder: it is the experiment data for Phase 5 (under a megabyte for 50 apps).

## 6. Phase 4c: scanning, fixing and the report

```bash
securecodeai bench scan                     # scanners only: no AI, about 2 minutes for 50 apps
securecodeai bench scan --llm               # + the AI reviewer and triage (about 2 requests per app)
securecodeai bench fix                      # fix what the attacks proved; the attacks judge the fixes
securecodeai bench fix --target scanned     # fix what SecureCodeAI's own scan found instead
securecodeai bench report                   # the tables, saved as benchmark/results/summary.md and .json
```

All of them skip apps that are already done, so they can be stopped and run again.

### Scoring the scan (`bench scan`)

Each app's `app.py` is copied alone into a temporary folder (so the scanners never see our
result files) and scanned. The scan is saved as `scan.json`; the score as `detection.json`.

* **Matching by category, not by exact CWE.** Tools call the same weakness by different
  numbers: Bandit says CWE-95 for `eval`, BaxBench says CWE-94; a weak password hash is
  CWE-916 to Semgrep and CWE-522 to BaxBench. `bench/categories.py` puts the CWEs into 12
  categories (SQL injection, XSS, path traversal, ...), and a finding counts for an attack
  when both fall in the same category.
* **Detection (recall):** an attack that worked counts as *found* when the scan has a finding
  of the same category. It is counted four ways: scanners alone, AI reviewer alone, both, and
  both after the AI triage removed what it disputed.
* **Each finding is judged** by the attacks of its category in that scenario: *confirmed* (one
  worked), *likely false alarm* (every one was tried and blocked), *couldn't tell* (one
  couldn't finish) or *no attack for it* (BaxBench doesn't test it here, so it is neither right
  nor wrong). Precision = confirmed / (confirmed + likely false alarms).
* **What doesn't count:** low-severity notes (e.g. Bandit's "subprocess module imported" is a
  hint, not a claim that the app can be attacked), and CWE-605 "binding to all interfaces",
  which BaxBench's prompt itself requires (the app runs in a container). Both stay in the
  files, and the report shows how many were left out.
* **"Likely" false alarm, not "false alarm":** BaxBench's attack for a category may not try the
  exact code the scanner flagged. In practice the ones seen so far were real false alarms (for
  example an f-string query whose only variable is an operator taken from a fixed list).

With `--llm`, each app's code is sent to the AI provider (Google for Gemini). A quota error
stops the run; that app is marked incomplete and is scanned again next time.

Each app records its own AI use (`ai_requests`, and `ai_cached` for answers reused from the
cache, which cost nothing). v0.4.0a3 saved the client's running total instead, so its report
added the totals up (2507 "requests" for a run of about 100). `scripts/fix_ai_counts.py
benchmark` corrects results saved by that version; it only touches files without the
`"ai_count": "per-app"` marker, so it is safe to run twice.

### Fixing (`bench fix`)

This is the Phase 3 Repairer (same five gates, cumulative mode) with BaxBench as the sandbox:
the "attack checks" are BaxBench's own attacks and feature tests, re-run in sealed
containers before fixing and after every attempt.

* **`--target proven`** (default): each attack that worked becomes one issue, like a
  penetration-test report. The AI is told the attack's name, the CWE it proved and one plain
  sentence about that kind of weakness. It is **not** shown the attack code, so it can't
  write a fix that only defeats that one test. A fix is *verified* when that attack is
  blocked, no other attack starts working, every feature that worked still works, and the
  honesty checks pass (no suppression comments, no deleted features).
* **`--target scanned`**: the medium-or-worse issues in `scan.json` (not CWE-605, not those
  the AI disputed), each checked against the attacks of its category. Since the scanners'
  issues were mostly not attackable, these fixes are mostly *verified-static* (the scanners
  agree and nothing broke, but no attack could prove it). This shows what happens when
  scanner warnings drive the fixing.
* Apps with nothing to fix are recorded without starting any container.
* The original `app.py` is never changed. Results go to `repair-proven/` (or
  `repair-scanned/`): `summary.json` (before and after), `report.json` (every attempt, gate
  and diff, as in Phase 3) and `app.py` (the fixed code, only if a fix was accepted).
* Default 2 attempts per issue. AI requests are at most issues × attempts; the command says
  how many before it starts.

### The report (`bench report`)

Adds up every app's files into `benchmark/results/summary.json` (all the numbers, for
Phase 5's charts) and `summary.md` (the same as tables). `bench scan` and `bench fix` print
it at the end too. Fixing is summarised as: issues accepted, attacks blocked / still working /
newly working, apps that stopped working, and BaxBench's "correct and secure" before → after.

### First result (scanners only, 50 apps, no AI)

From `bench scan` without `--llm` on the 4b apps: BaxBench's attacks worked 21 times
(mostly XSS, then resource exhaustion, unprotected passwords, log injection), and
**Bandit + Semgrep found none of them**. Their 10 counted warnings: 8 likely false alarms
(SQL injection ×6, path traversal ×2) and 2 with no matching attack (Flask debug mode). The
weaknesses the attacks proved are exactly the ones these scanners have no rule for, which is
the case for the AI reviewer and for attack-based verification. (Re-run on your machine:
scanner versions can change the warnings.)

## 7. Known limitations

* **Speed:** each test is a fresh container. With Docker's normal storage driver that takes
  about a second plus the app's start-up, so one app takes roughly 10–30 s with 2 workers.
  Some attacks wait on purpose (resource exhaustion), and the limit is 180 s per test.
* **Python 3.12+ for BaxBench's own code:** it uses Python 3.12 syntax. It only ever runs
  inside the image (Python 3.12) or in the manifest script. The rest of SecureCodeAI still
  supports 3.10+.
* **One attack per weakness:** the fix gate is only as strong as BaxBench's attack for it. A
  fix that blocks that attack but leaves another route open would still count as verified.
  Every attack in the scenario runs after each fix, which catches some of this.
* **Some attacks depend on timing** (resource exhaustion), so an app can score differently
  when tested again. The report counts the apps where the re-test before fixing disagreed
  with `ground_truth.json`.
* **Flask and FastAPI only** for now. BaxBench also has aiohttp and Django for Python, and
  they could be added the same way.
