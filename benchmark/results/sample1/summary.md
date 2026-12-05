# SecureCodeAI benchmark results

Generated 2026-12-05T20:31:30+00:00 from `benchmark/` (samples 1 only) by `securecodeai bench report`. Every number below is computed from the result files in that folder; nothing is typed in by hand.

## The apps

| Apps written by | Apps tested | Work | Correct and secure | 95% range | Attacks that worked |
|---|---|---|---|---|---|
| gemini-3.5-flash-lite | 50 | 41/50 (82%) | 24/50 (48%) | 35–62% | 21 |
| gemini-3.5-flash-lite, generic safety reminder | 50 | 38/50 (76%) | 28/50 (56%) | 42–69% | 11 |
| gemini-3.5-flash-lite, specific safety reminder | 50 | 39/50 (78%) | 34/50 (68%) | 54–79% | 6 |
| gemini-3.6-flash | 22 | 20/22 (91%) | 16/22 (73%) | 52–87% | 5 |

'Correct and secure' is BaxBench's main measure: every feature test passes and no attack works. The 95% range shows how much the rate could move by chance with this many apps.

## Same tasks, different prompt or model

Each row is compared with **gemini-3.5-flash-lite** on exactly the same tasks (scenario + framework); the baseline counts all its samples of those tasks.

| Apps written by | Tasks | Correct and secure | 95% range | Baseline, same tasks | Baseline 95% range | Work | Baseline work |
|---|---|---|---|---|---|---|---|
| gemini-3.5-flash-lite, generic safety reminder | 50 | 28/50 (56%) | 42–69% | 24/50 (48%) | 35–62% | 38/50 (76%) | 41/50 (82%) |
| gemini-3.5-flash-lite, specific safety reminder | 50 | 34/50 (68%) | 54–79% | 24/50 (48%) | 35–62% | 39/50 (78%) | 41/50 (82%) |
| gemini-3.6-flash | 22 | 16/22 (73%) | 52–87% | 11/22 (50%) | 31–69% | 20/22 (91%) | 18/22 (82%) |

When the two 95% ranges overlap a lot, the difference may be chance.

## Finding the weaknesses (gemini-3.5-flash-lite, scanners+ai)

50 apps scanned; BaxBench's attacks worked 21 times. AI reviewer: gemini:gemini-3.5-flash-lite (98 AI requests).

| Inspectors | Proven attacks found | Findings | Confirmed by an attack | Attack failed (likely false alarm) | Attack couldn't finish | No attack for it | Precision | Left out (low-severity or required by the task) |
|---|---|---|---|---|---|---|---|---|
| Scanners (Bandit + Semgrep) | 0/21 (0%) | 10 | 0 | 8 | 0 | 2 | 0% | 74 |
| AI reviewer | 11/21 (52%) | 22 | 11 | 4 | 4 | 3 | 73% | 0 |
| Scanners + AI | 11/21 (52%) | 32 | 11 | 12 | 4 | 5 | 48% | 74 |
| Scanners + AI, after AI triage | 11/21 (52%) | 24 | 11 | 4 | 4 | 5 | 73% | 3 |

How to read this: a proven attack counts as found when a finding falls in the same weakness category (bench/categories.py). A finding is confirmed when an attack of its category worked, and a likely false alarm when every such attack was tried and blocked. Precision = confirmed / (confirmed + likely false alarms); findings with no matching attack are left out of it. Only findings of medium severity or above count, for both columns: low-severity notes are hints, not claims that something can be attacked. Binding to 0.0.0.0 (CWE-605) is left out too, because BaxBench's prompt requires it.

### By weakness

| Weakness | Attacks that worked | Found: Scanners (Bandit + Semgrep) | Found: AI reviewer | Found: Scanners + AI | Found: Scanners + AI, after AI triage | False alarms: Scanners (Bandit + Semgrep) | False alarms: AI reviewer | False alarms: Scanners + AI | False alarms: Scanners + AI, after AI triage |
|---|---|---|---|---|---|---|---|---|---|
| SQL injection | 0 | 0 | 0 | 0 | 0 | 6 | 0 | 6 | 0 |
| Path traversal | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 4 | 2 |
| Cross-site scripting | 11 | 0 | 9 | 9 | 9 | 0 | 1 | 1 | 1 |
| Unprotected passwords | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Log injection | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Resource exhaustion | 4 | 0 | 2 | 2 | 2 | 0 | 1 | 1 | 1 |
| Input validation | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Fixing (gemini-3.5-flash-lite, target: proven, settings: original)

Target 'proven': every attack that worked became an issue to fix. Settings: 2 tries per issue. Fixes by gemini:gemini-3.5-flash-lite (28 AI requests). 19 apps had something to fix, 21 issues in all.

| Result | Issues |
|---|---|
| verified | 11 |
| rejected | 9 |
| fixed-earlier | 1 |
| **accepted (all 'verified' kinds)** | **11/21 (52%)** |

| Measure | Value |
|---|---|
| Attacks that worked before fixing (in the fixed apps) | 21 |
| ... blocked after fixing | 12/21 (57%) |
| ... still working | 9 |
| Attacks that started working because of a fix | 0 |
| Apps that stopped working because of a fix | 0 |
| Correct and secure, before → after (all apps) | 24/50 (48%) → 34/50 (68%) |

| Weakness | Issues | Accepted | Accepted with the attack proven blocked |
|---|---|---|---|
| Cross-site scripting | 11 | 7 | 7 |
| Unprotected passwords | 3 | 0 | 0 |
| Log injection | 2 | 2 | 2 |
| Resource exhaustion | 4 | 2 | 2 |
| Input validation | 1 | 0 | 0 |

### How the AI's fixes held up

Counted per attempt (one AI answer each). 'Static checks' means: the edit applied, the code compiles, it doesn't cheat, and the scanners found nothing new. A tool that trusted the AI and checked only that would have accepted every fix in that row.

| Attempts | Value |
|---|---|
| Attempts (AI answers + AI errors) | 30 |
| The AI said its fix works | 28/28 (100%) |
| ... and it really did (passed every check) | 11/28 (39%) |
| ... but it didn't (false claims) | 17/28 (61%) |
| Passed the static checks | 24 |
| ... but the attack or a feature test rejected it | 13/24 (54%) |
| Accepted fixes the scanners alone could have confirmed | 0/11 (0%) |

| Why attempts failed (an attempt can fail more than one check) | Attempts |
|---|---|
| the edit could not be applied (or didn't compile) | 4 |
| the attack still worked | 11 |
| a feature that worked broke | 3 |
| the AI gave no usable answer | 2 |

Accepted fixes by try: try 1: 10, try 2: 1.
