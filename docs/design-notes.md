# Design notes: Phase 1

Decisions and gotchas found while building the scanner layer. Most are worth a
line in the project report or viva, because each one is a real-world reason a
naive "just run the scanners" approach gives wrong answers.

## 1. One shared `Finding` schema first

Every detector converts to `Finding` (tool, rule, CWE, severity, location,
snippet, dependency info). Grouping, scoring, fix generation and verification
only see `Finding`s, so modules can be built in parallel by different people.
Raw tool severity and confidence are kept (`tool_severity`, `tool_confidence`)
next to our normalised values, so nothing is lost.

## 2. Semgrep silently skips files in normal projects

Two defaults made Semgrep report **zero findings** on our fixtures:

* its default `.semgrepignore` skips `tests/` directories;
* inside a git repo it only scans files git tracks, and AI-generated code is
  often not committed yet.

Fix: the Semgrep wrapper copies the target into a temp folder with its own
empty `.semgrepignore` and runs with `--no-git-ignore`. The scanner now sees
exactly what it was given.

## 3. Tools phone home

`semgrep --version` contacts semgrep.dev and hangs when it is unreachable
(campus networks, firewalls, sandboxes). We read versions from package metadata
and run every subprocess with `SEMGREP_ENABLE_VERSION_CHECK=0` and metrics off.
The code scanners work fully offline; only pip-audit and the package checker
need PyPI.

## 4. Bandit's CWE labels need correcting

Bandit attaches a CWE to every check, but some are imprecise: `eval` is labelled
CWE-78 (OS command injection) and `yaml.load` CWE-20 (input validation). That
stopped Bandit's findings from merging with Semgrep's for the same line. We
override four mappings (`BANDIT_CWE_OVERRIDES` in `bandit_scanner.py`), each
commented with the reason.

## 5. Pattern rules vs taint rules

* Pattern rules (e.g. `scai-sqli-formatted-query`) flag a dangerous construct
  anywhere: higher recall, more false positives.
* Taint rules (e.g. `scai-ssrf`) flag only when Flask request data reaches the
  sink: higher precision, but Semgrep CE taint is intraprocedural. In
  `db.py`, the username reaches the f-string SQL through a function parameter,
  which taint can't follow; only the pattern rule and Bandit catch it.

This trade-off is measurable in Experiment A (detection).

## 6. Sanitiser naming convention and its loophole

Taint analysis can't see guards like `if host not in ALLOWED: abort(400)`, so a
correctly validated SSRF still showed as vulnerable. We treat helpers named
`safe_*`, `validated_*`, `allowed_*` as sanitisers. **Loophole:** an LLM "fix"
could wrap input in an empty `safe_url()` and pass the static re-scan. This is
a concrete example of the static-verification gap the project measures, and
the reason Phase 3 replays the exploit instead of trusting the re-scan.

## 7. Supply-chain checks beyond CVEs

pip-audit only knows published advisories. The package checker adds:

| Check | Severity | Why |
|---|---|---|
| Name not on PyPI | HIGH | Hallucinated name; anyone can register it (slopsquatting) |
| 1 edit from a popular name | HIGH if < 90 days old, MEDIUM if < 2 years, else LOW | Typosquat; age separates attacks from old look-alikes |
| First published < 30 days ago | LOW | No track record |
| Pinned version never published | LOW | Hallucinated version number |

The edit distance counts an adjacent swap as one edit (`reqeusts` vs
`requests`), since swaps are the most common typo. Plain Levenshtein counts
them as two, and our first version missed exactly this case.

Vulnerable dependencies are reported **one finding per package** with the
lowest version that fixes every advisory, because that is the action a
developer takes; a per-advisory list floods the report.

## 8. Grouping rule (Phase 1)

Two code findings are the same issue if: same file, lines within 2 (or
overlapping), and CWEs in the same cluster (e.g. CWE-259/798/321 are all
"hard-coded secret"). Group severity is the maximum of its members. This is
deliberately simple and explainable; Phase 2 replaces it.

## 9. Fixture results are a sanity check, not a result

On `vuln_flask_app`, the combined scanners find 23 of 24 planted issues
(the IDOR needs semantic review), with per-tool recall of roughly 38% for
Bandit and 67% for Semgrep alone. Because the rules were written while looking
at the fixture, these numbers are optimistic by construction. Report only
numbers from held-out code (BaxBench, own scenarios written before the rules
are tuned, or code generated after rules are frozen).
