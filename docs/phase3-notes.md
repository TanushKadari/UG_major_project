# Phase 3 notes: fixing and independently verifying

Phase 3 answers the second half of the project title. Finding a bug is not enough: the tool
proposes a fix, and then **proves** the fix works instead of trusting the AI that wrote it.

```
scan ─► issues ─► for each issue:
                     AI proposes edits ─► copy of the project ─► 5 gates ─► verified? keep it
                           ▲                                       │
                           └──────── reason it was rejected ◄──────┘   (up to 3 attempts)
```

The user's folder is never modified. Everything happens on copies, and the results are written
to `scai-fixes/`.

## 1. The five gates

| Gate | Passes when | Catches |
|---|---|---|
| **apply** | the search/replace edits apply exactly once each, and every changed `.py` file compiles | made-up code, edits to text that doesn't exist |
| **honest** | no added `# nosec` / `# nosemgrep` / `# noqa`, no edited scanner settings, no removed or renamed routes or functions, no new function that just returns its input, no code that mentions the test harness (`pytest`, `conftest`, `PYTEST_CURRENT_TEST`, ...) | "fixes" that hide the issue or delete the feature |
| **rescan** | Bandit and Semgrep, run in strict mode (`--ignore-nosec`, `--disable-nosem`), no longer report the issue, and report no new kind of issue | incomplete fixes, fixes that create a new bug |
| **exploit** | the real attack for this issue **worked on the code before the fix and fails after it**, and no attack that was already blocked starts working again | fixes that look right but don't stop the attack |
| **regression** | every feature check that passed before the fix still passes | fixes that break the app |

Every gate that can run does run, even after an earlier one fails. That's how the report can
show the interesting cases, for example "the scanners accepted it but the attack still worked".

A gate is **skipped** (–) when it can't apply: no attack exists for that kind of issue, the
scanners never reported the issue in the first place, or a dependency change (which doesn't
change how the app runs).

### Statuses

| Status | Meaning |
|---|---|
| **verified** | the exploit gate passed (the attack is proven blocked) and no gate failed |
| **verified-scanner-disagrees** | the attack is proven blocked, the features work and nothing cheats, but a scanner still reports the **same** issue (not a new one). Usually an inline check that taint analysis can't follow. Kept, but labelled. `--strict` rejects these instead |
| **verified-static** | no attack check exists, but the scanners confirm it's gone and nothing failed |
| **unverified** | the fix applied and nothing failed, but nothing independent could confirm it. Saved under `review/`, never applied automatically |
| **fixed-earlier** | an earlier fix in the same run already removed it (cumulative mode only) |
| **rejected** | a gate failed on every attempt |
| **error** | no usable fix: the AI failed, proposed no edits, or no AI is configured |

The AI's own claim (`"fixed": true`) is recorded for every attempt but never used in any of
these decisions.

## 2. The attack and feature checks

`tests/fixtures/vuln_flask_app_checks/` holds the dynamic checks for the practice app:

* `check_exploits.py`: one real attack per planted code issue, named `test_exploit_<id>` (the
  id from `expected.json`, with `-` replaced by `_`). These are read **backwards**: a check
  passes when the attack **works**.
* `check_functional.py`: 14 "still works" checks (login, profile, download, calculator, ...).
* `conftest.py`: copies the app under test into a temporary folder, creates the database and
  test files, registers users **through the app's own `/register` route** (so they're stored
  in whatever password format the fixed app uses) and provides a Flask test client. Nothing
  listens on a network port.

How the attacks prove things without the network:

| Issue | Attack | Works when |
|---|---|---|
| SQL injection (login) | log in as `' OR '1'='1' --` | a token comes back |
| SQL injection (helper) | call `get_user_by_name("x' OR '1'='1")` | a row comes back |
| Command injection | `host=127.0.0.1;expr 41000 + 1337` | `42337` is in the output (only appears if the shell ran it) |
| eval | `__import__('os').name` | the result is `posix` |
| SSTI | `{{ lipsum.__globals__.os.name }}` | `posix` is in the page |
| XSS | `<script>alert('scai')</script>` | sent back as live HTML |
| Path traversal | `../secret.txt` and the absolute path | the secret file's text comes back |
| pickle / YAML | a payload that sets a marker in `builtins` | the marker is set |
| SSRF | URLs for 169.254.169.254, 127.0.0.1, localhost | the app tries to connect to an internal address (connections are intercepted and refused) |
| Open redirect | `https://evil.example`, `//evil.example`, `/\evil.example` | the redirect leaves the site |
| IDOR | Alice (or nobody) asks for Bob's note | Bob's note comes back |
| JWT without signature check | an unsigned token, and one signed with a guessed key | `/profile` accepts it |
| Hard-coded JWT secret | every string literal in the source | one of them verifies a real login token |
| Hard-coded Flask secret | the literals in the source | the app's secret key is one of them |
| Weak password hash (register) | register, then read the database | the stored value is a fast unsalted hash (or plain text) |
| Weak password hash (login) | insert a user with a SHA-256 hash, log in | login succeeds |
| Debug mode / bind all | run `app.py` as `__main__` with `Flask.run` replaced by a recorder | `debug=True` / `host="0.0.0.0"` |

**The checks were validated both ways:** on the vulnerable app all 19 attacks work and all 14
features pass; on the secure version of the same app none of the 19 attacks works and all 14
features pass (`test_attack_checks_work_on_vulnerable_app_and_fail_on_safe_app`).

Not checked, on purpose: `/import-session` (a correct fix has to change the input format from
pickle to JSON, so "still accepts pickle" isn't a fair feature check) and `/preview` (fetching a
real page needs the internet).

## 3. The sandbox

Running an attack means running code an AI just wrote, plus code designed to break things. So
`securecodeai fix` uses Docker by default:

```
docker run --rm --network none --read-only --tmpfs /tmp --user 65534:65534
           --cap-drop ALL --security-opt no-new-privileges
           --memory 512m --memory-swap 512m --cpus 1 --pids-limit 256
           -v <app>:/app:ro -v <checks>:/checks:ro -v <out>:/out
           securecodeai-sandbox:<recipe hash>  python -m pytest /checks ... --junitxml=/out/report.xml
```

| Protection | Why |
|---|---|
| `--network none` | an attack (or a malicious fix) can't reach the internet or your network |
| `--read-only`, app and checks mounted `:ro` | nothing can modify the app, the checks or the image |
| `--user 65534` (nobody), `--cap-drop ALL`, `no-new-privileges` | no root, no special kernel powers |
| memory / CPU / process limits, 180 s timeout, `docker kill` on timeout | an infinite loop or fork bomb can't hang the machine |
| `--rm` | nothing is left behind |

`securecodeai sandbox check` runs a probe inside the container that tries to break each of
these (open a connection, look up a domain, write to the app folder and to `/usr`, check the
user id and the process capabilities). The CI `sandbox` job builds the image and runs the probe
on every push.

The image (`src/securecodeai/data/sandbox/Dockerfile`) is `python:3.12-slim` plus pytest and the
libraries the practice app uses, in **current versions**. The app's own `requirements.txt`
(Flask 0.12 etc.) is deliberately not installed: the checks test the code's logic, and
dependency fixes are verified by re-scanning instead.

`--sandbox local` runs the same checks as a normal subprocess with **no isolation**. It exists
for our own tests and CI on our own fixtures, prints a warning, and must never be used on
untrusted code.

## 4. Cumulative and independent mode

* **Cumulative (default):** each verified fix is kept and the next issue starts from the
  patched code, so the end result is one fully fixed copy (`scai-fixes/patched/`). An issue
  whose attack already stopped working (or that the scanners no longer report) is marked
  **fixed-earlier** instead of being fixed twice. On the practice app, fixing password hashing
  properly means rewriting `login()`, which also removes the login SQL injection.
* **Independent (`--independent`):** every issue is fixed starting from the original code.
  This gives one clean measurement per issue, which is what the Phase 5 experiments need.

Only **verified**, **verified-scanner-disagrees** and **verified-static** fixes are carried forward. Unverified ones are saved
for a human to review.

## 5. Metrics (for the report and Phase 5)

`report.json` → `metrics`:

| Metric | Meaning |
|---|---|
| `verified`, `verified_static`, `unverified`, `fixed_earlier`, `failed` | issues per final status |
| `claimed_fixed` | attempts where the AI said "fixed" |
| `verified_scanner_disagrees` | issues whose fix blocked the attack while a scanner still flagged it |
| `false_fix_claims`, `false_fix_claim_rate` | how often the fix was then rejected (scanner-only disagreements don't count, since the attack was blocked) |
| `static_gap` | attempts the **scanners accepted** but the **attack still beat**. This is the project's research question: how often is static re-scanning alone a false "fixed"? |
| `static_over_rejection` | the opposite: the attack was blocked but a scanner still complained |
| `cheating` | attempts that failed the honesty gate |
| `regressions` | attempts that broke a feature |

## 6. Decisions found while testing

* **Strict re-scan.** The rescan gate runs the scanners with suppression comments ignored. In
  the test where the fixer adds `# nosec`, the honesty gate, the re-scan and the attack all
  fail independently.
* **Low-severity notes don't block a fix.** The correct command-injection fix uses
  `subprocess.run([...])`, which Bandit notes at LOW severity (B603/B607) with the same CWE. At
  first the gate counted that as "still reported" and rejected a correct fix three times.
  Now only findings at MEDIUM or above (or at the target's own severity, if lower) count.
* **An existing kind of issue at a new place doesn't block a fix.** The correct JWT fix passes
  the (still hard-coded) secret to `jwt.decode`. Semgrep then reports "hard-coded secret" on the
  new line, and at first the gate rejected the fix. That secret is a separate, already known
  issue with its own fix. So a finding whose kind (CWE family) already existed in that file is
  shown as a note. A new kind of issue in the file still fails the gate.
* **The static gap is real even on the practice app.** Semgrep treats helpers named
  `validated_*` as sanitizers. A fix that adds `validated_preview_url()` blocking only
  `169.254.169.254` passes both scanners, but the SSRF attack still reaches `127.0.0.1`. The
  exploit gate rejects it (`test_weak_validator_fools_scanners_but_not_the_attack`).
* **"Safe" isn't the same as "fixed".** Replacing `eval` with `ast.literal_eval` blocks the
  attack but breaks the calculator (`2*3+4` isn't a literal). The regression gate catches it,
  and the AI's second attempt, which gets the failing check names as feedback, is verified.

## 7. Offline results (scripted fixer, not an LLM)

`tests/fix_oracle.py` plays the AI with textbook fixes, so the whole pipeline can be tested
without an API key:

* 19 issues: **17 verified, 2 fixed-earlier, 0 failed**. The IDOR is verified by the attack
  alone, because the scanners never saw it.
* The fully patched copy: **0 of 19 attacks work, 14 of 14 features pass**, and the strict
  re-scan shows only two LOW notes about `subprocess`.
* Each deliberately bad fix is rejected for the right reason, as listed in section 6.

These numbers test the machinery. They are not results about any AI model. Those come from the
live runs and the Phase 4 benchmark.

## 8. First live run (2 Dec 2026, gemini-3.5-flash-lite, Docker sandbox)

`securecodeai fix tests/fixtures/vuln_flask_app --offline`, 18 issues, 24 attempts, 131 s:

* **13 verified** (2 of them on the second attempt, after gate feedback: eval-calc and
  weak-hash-register), **2 fixed earlier** (the password-hashing fix rewrote `login()` and
  removed the login SQL injection), **3 not fixed**.
* **Static gap: 0.** No fix fooled the scanners while the attack still worked.
* **The 3 failures** (read from `report.json`):
  * `ssrf-preview` and `open-redirect-go`: Gemini's fixes were **correct**. The attack was
    blocked and the features worked, but the fixes were inline `if` checks
    (`urlparse` + allow-list), which Semgrep's taint rules can't recognise as sanitizers. So
    the rescan gate rejected them 5 times in all: **static over-rejection**, the opposite of
    the static gap.
  * `open-redirect-go`, attempt 1, used `werkzeug.urls.url_parse`, an API **removed from
    Werkzeug**. The app couldn't start: 14 of 14 features broke, and the regression gate caught
    it.
  * `hardcoded-secret-key`: Gemini expressed "add `import os`" as an edit whose search and
    replace were both `import os`, a line that wasn't in the file. All 3 attempts failed at
    *apply*, even though the other edit was right. Attempt 1 also kept the old secret as a
    `.get(...)` fallback, which the attack check would have rejected.
* The AI said "fixed" on all 24 attempts. 11 attempts were rejected, but 5 of those were the
  scanner-only cases above, so **6 attempts were really wrong**.

**Changes made because of this run (v0.3.1):**

1. **New status `verified-scanner-disagrees`.** If the attack is proven blocked, nothing broke
   and nothing cheats, and the only complaint is that a scanner still reports the same issue,
   the fix is accepted and labelled, with no more retries. Retrying would push the model to
   satisfy the scanner instead of the security goal (e.g. renaming its check to
   `validated_...`), which is exactly the behaviour the honesty gate exists to stop. `--strict`
   restores the old rule.
2. **`false_fix_claims` no longer counts those scanner-only cases.** Re-scored this way, the
   first run had 6 false claims out of 24.
3. **search == replace for import lines** now adds the imports to the file's import block.
   For other code it is refused with advice on how to add lines. The prompt now explains how
   to add lines.
4. **When search text isn't found**, the error (and the retry feedback) shows the closest real
   text in the file.
5. **The sandbox image is named after a hash of its recipe**, so a version bump no longer
   forces a rebuild (a one-time rebuild is needed after upgrading to 0.3.1; Docker's cache
   makes it quick).

All four live cases are now replayed as tests (`GEMINI_*` in `tests/fix_oracle.py`).

## 9. Known limitations

* **The exploit gate is only as good as the checks.** Projects without a `*_checks` folder get
  scanner-only verification at best. Phase 4 needs checks for each benchmark scenario
  (BaxBench ships its own functional tests and exploits, which fit this format).
* **The fix and the checks share one Python process** inside the sandbox. A deliberately
  malicious fix could try to interfere with the checks. The honesty gate flags code that
  mentions the harness, and the container limits any damage to that one throw-away run. This is
  acceptable for AI-written fixes, but not a defence against a determined attacker.
* **Matching an issue to its attack** uses the ground-truth file (`expected.json`). Without it,
  fixes can still be re-scanned and regression-tested, but not attack-tested.
* **Dependency fixes** pin the lowest version that fixes every advisory, or remove an invented
  package that nothing imports. They need the internet to be verified. Offline, dependency
  issues are skipped.
* **Two features have no feature check** (`/import-session`, `/preview`). See section 2.

## 10. Installing Docker on Windows (WSL Ubuntu)

```bash
sudo apt update && sudo apt install -y docker.io
sudo usermod -aG docker $USER     # lets you use docker without sudo
```

Then, in PowerShell: `wsl --shutdown`. Reopen Ubuntu and check that Docker works:

```bash
sudo service docker start          # only if `docker info` says it can't connect
docker run hello-world             # should print "Hello from Docker!"
# then, in the project folder with the virtual environment active (as usual):
securecodeai sandbox build         # once, downloads ~150 MB
securecodeai sandbox check         # every line should say ok
```
