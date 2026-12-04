# Phase 4 notes: the benchmark

Phase 3 proved fixes on one practice app that we wrote ourselves. Phase 4 builds a
benchmark of **AI-written apps the tool has never seen**, each with its own feature
tests and real attacks, so Phase 5 can measure detection and repair properly.

It is built on **BaxBench** (Vero et al., ICML 2025, MIT License): 28 backend "orders"
(a login page, a forum, a wiki, a file search, a shopping cart...), each with feature
tests and security tests written by experts. Phase 4 comes in three patches:

| Patch | What it adds | Status |
|---|---|---|
| **4a** | BaxBench's scenarios and tests, run inside our sealed sandbox | this patch |
| 4b | AI models write the apps from BaxBench's prompts (Flask and FastAPI), resumable | next |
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

## 5. Known limitations

* **Speed:** each test is a fresh container. With Docker's normal storage driver that takes
  about a second plus the app's start-up, so one app takes roughly 10–30 s with 2 workers.
  Some attacks wait on purpose (resource exhaustion), and the limit is 180 s per test.
* **Python 3.12+ for BaxBench's own code:** it uses Python 3.12 syntax. It only ever runs
  inside the image (Python 3.12) or in the manifest script. The rest of SecureCodeAI still
  supports 3.10+.
* **Flask and FastAPI only** for now. BaxBench also has aiohttp and Django for Python, and
  they could be added the same way.
