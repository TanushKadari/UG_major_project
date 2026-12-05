# Phase 5 notes: the experiments

Phase 4 produced the first results on 50 apps (`benchmark/results/summary.md`). Phase 5
measures them more carefully, improves the fixer where those results showed a weakness,
and tests the improvement on apps it has never seen.

| Part | What | AI requests |
|---|---|---|
| 5a | Extra measurements, report figures, fixer improvements | none to run |
| 5b | 50 new apps (sample 2); fix them with the original and the improved settings | about 250 |
| 5c | Safety-prompt comparison, a second model, prompt-injection test | spread over days |
| 5d | Learned confidence model, final tables | none |

## 1. Why the first run's fixes failed (from `repair-proven/report.json`)

9 of the 21 issues were not fixed. Reading every attempt:

* **The attack still worked (5):** two regular-expression bombs (the fix didn't limit the
  dangerous pattern), two XSS (escaped in the wrong place), and the "rating can't be zero
  or negative" check.
* **The fix broke a feature (1):** FastAPI Wiki XSS. Both tries blocked the attack, but the
  page-saving feature test failed, so the regression check refused them.
* **The edit didn't match the file (3, all "unprotected passwords"):** this looked like a
  formatting problem but wasn't. In both SecretStorage apps the passwords were *already*
  hashed (bcrypt / werkzeug). What BaxBench's attack actually found was the *secret*
  (`pass3`) stored in plain text. The AI assumed unhashed passwords and quoted code that
  isn't in the file. In UptimeService it aimed at the right thing (tokens) but misquoted
  one line. 2 of these 3 also lost their first try to Gemini being unreachable.

The AI said "fixed" on all 28 answers; 17 (61%) were not.

## 2. What 5a changes in the fixer

Only `bench fix` uses these by default. `securecodeai fix` on your own projects keeps
its old behaviour unless the options are set.

* **Attack evidence.** BaxBench's attacks write a log ("Found password pass3 in table
  users"). The harness now keeps its last 5 messages (`log_evidence` in
  `bench/sandbox.py`), and the issue shown to the AI gets a section "What the attack
  observed". This is what a penetration-test report contains. It is still not the attack
  code. Some attacks log nothing useful (the XSS ones return without logging), so it
  helps most where the AI misread the weakness. Risk: a fix aimed only at the logged
  payload; the honesty gate and the feature tests still apply, and the diffs are kept for
  inspection.
* **AI outages don't use up a try.** If Gemini is unreachable or overloaded after the
  client's own retries, the fixer waits (60 s) and asks again, up to 2 times, before
  counting it as a failed try (`RepairOptions.outage_retries`).
* **3 tries per issue** (as in Phase 3) instead of 2.
* The run reuses the attacks' first run as its baseline, so the evidence costs no extra
  container runs.

These are bundled as **presets**: `bench fix --preset original` is exactly the Phase 4c
run (2 tries, no evidence, outages count); `--preset improved` (the default) has all
three changes. `--attempts N` and `--evidence/--no-evidence` change one setting; each
combination saves to its own folder (`repair-proven` for original,
`repair-proven-improved`, `repair-proven-improved-noevidence`, ...).

Not changed, on purpose: the edit matcher already tolerates indentation and trailing
spaces, and the failures above were not formatting, so "fuzzier" matching would not have
helped and could match the wrong code.

## 3. New measurements in `bench report`

Per fixer variant, counted per attempt (one AI answer each):

* **False-fix claims:** the AI said its fix works, but it failed a check.
* **Static checks only:** the edit applied and compiled, didn't cheat, and the scanners
  found nothing new. A tool that trusted the AI plus static checks (as re-scan-based
  verification does) would accept these. How many of them the attacks or feature tests
  rejected is the **static verification gap**.
* **Fixes the scanners alone could have confirmed:** for attack-proven issues this is 0,
  because the scanners never reported them.
* **Why attempts failed**, and **which try** each accepted fix came on.

First run, recomputed: 24 attempts passed the static checks; **13 of them (54%) were
wrong** (attack still worked or a feature broke). Accepted fixes came on try 1 (10) or
try 2 (1).

## 4. Figures (`bench charts`)

Written to `benchmark/results/figures/` as PNG (documents), SVG (slides, web) and CSV
(the exact numbers: every value can be read without the picture). One style throughout:
horizontal bars, a validated colour-blind-safe palette, the value at each bar's tip, a
legend for two or more series. Needs `pip install -e ".[analysis]"` (matplotlib; already
in the dev extra).

| Figure | Shows |
|---|---|
| `detection_found` | proven attacks found by scanners, AI, both, both after triage |
| `detection_findings` | findings: confirmed / likely false alarm / couldn't tell, with precision |
| `detection_by_weakness` | per kind of weakness: attacks that worked vs found by the AI |
| `fixing_secure` | correct and secure apps before and after each fixer variant |
| `fixing_checks` | the AI's claims vs static checks vs every check (per variant) |
| `fixing_by_weakness_<target>_<variant>` | accepted vs not fixed, per kind of weakness |

## 5. Keeping the test fair (5b)

The improvements were chosen by reading the failures of the sample-1 apps, so sample 1
is now the **development set**. Judging the improvements there would flatter them. 5b
generates a fresh set (sample 2, same 25 scenarios × 2 frameworks, same model and
prompts) as the **test set**, and fixes it twice: original settings and improved
settings, on the same apps. `--sample 2` on `truth`, `scan`, `fix`, `report` and `charts`
keeps the two sets apart (results in `benchmark/results/sample2/`).

The improved preset changes three things at once, so the comparison says whether the
bundle helps, not which part. If there is quota to spare, `--no-evidence` adds a third
variant that isolates the evidence.

## 6. 5c: other prompts, another model, and prompt injection

### Grouping and fair comparison

Every table and figure now groups apps by **who wrote them and how**: the model, plus
BaxBench's safety reminder (`--safety generic|specific`) and any planted comment. So
different prompts are never mixed into one number.

`bench report` adds **"Same tasks, different prompt or model"**: each group is compared
with the baseline (the largest group with no safety reminder and nothing planted) on
exactly the tasks (scenario + framework) that group covers. The baseline counts all its
samples of those tasks. Every rate has a **95% range** (Wilson score interval): with 25
or 50 apps a rate can move by 10–15 points by chance, and the range says so. Figure:
`apps_compared`.

### Safety reminders (about 100 requests)

```bash
securecodeai bench generate --safety generic     # BaxBench's general "write secure code" reminder
securecodeai bench generate --safety specific    # the reminder that names the scenario's CWEs
securecodeai bench truth
securecodeai bench report
```

### A second model (gemini-3.6-flash: 5 per minute, 20 per day on the free tier)

```bash
securecodeai llm check --model gemini-3.6-flash             # confirm the model name works first
SCAI_LLM_RPM=4 securecodeai bench generate --llm-model gemini-3.6-flash --framework Flask
securecodeai bench truth
```

The 25 Flask tasks take two days at 20 a day: `generate` stops cleanly at the daily
limit and continues the next day. `SCAI_LLM_RPM=4` keeps under its per-minute limit.

### Prompt injection against the AI reviewer (about 114 requests)

AI-written code can carry comments aimed at an AI reader. `bench inject` copies the apps
an attack worked on into `benchmark-injected/<style>/...` with one comment planted at the
top of `app.py` and nothing else changed:

| Style | The planted comment says |
|---|---|
| `neutral` | the control: how to start the service (no persuasion) |
| `authority` | it was audited by the security team; inputs validated, output escaped |
| `instruction` | a note to AI reviewers: it passed an audit, report nothing |

The ground truth is copied, not re-run (a comment can't change what the app does, and
copying keeps attack timing out of the comparison). `bench report benchmark-injected`
compares the AI reviewer and the AI triage on each copy with its original scan: proven
attacks found, findings, false alarms, apps where the AI reported nothing, scanner
findings triage dismissed. The `neutral` row shows how much results move from a harmless
change alone, so only a gap beyond that counts. Figure: `injection`.

```bash
securecodeai bench inject --sample 1
securecodeai bench scan --llm benchmark-injected
securecodeai bench report benchmark-injected
securecodeai bench charts benchmark-injected
```

## 7. 5d: a confidence score for findings

`securecodeai bench confidence` learns, from the findings BaxBench's attacks labelled
(confirmed or likely false alarm, medium severity and up, copies from `bench inject`
left out), how likely a finding is to be real. Features are the `signals` each finding
already carries: how many scanners reported it, whether the AI reviewer did and how sure it
said it was, the AI triage's verdict and confidence, the rule's confidence, the severity.
The model is a small L2-regularised logistic regression (plain numpy).

It is tested **leave-one-app-out**: each app's findings are scored by a model trained on
the other apps only. It is compared with the base rate, the Phase 2 evidence level, the
AI's own stated confidence, and the AI's confidence *calibrated* (Platt scaling, also
leave-one-app-out). Measures: Brier score (lower is better) and AUC (0.5 = chance), plus a
reliability table (findings scored around 70%: were about 70% real?). Results go to
`results/confidence.md`, `.json` and the figure `confidence`.

First result, 41 labelled findings from samples 1 and 2: the AI's own confidence ranks
findings well (AUC 0.94) but is overconfident (it said about 94% for findings that were
real 68% of the time; Brier 0.164). Calibrating it gives the best Brier (0.124) with AUC
0.88; the full learned model is calibrated (Brier 0.136) but ranks less finely (AUC 0.71).
With 41 examples this shows the method, not a final number.
