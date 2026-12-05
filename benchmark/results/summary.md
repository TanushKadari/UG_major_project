# SecureCodeAI benchmark results

Generated 2026-12-05T20:31:07+00:00 from `benchmark/` by `securecodeai bench report`. Every number below is computed from the result files in that folder; nothing is typed in by hand.

## The apps

| Apps written by | Apps tested | Work | Correct and secure | 95% range | Attacks that worked |
|---|---|---|---|---|---|
| gemini-3.5-flash-lite | 100 | 80/100 (80%) | 48/100 (48%) | 38–58% | 41 |
| gemini-3.5-flash-lite, generic safety reminder | 50 | 38/50 (76%) | 28/50 (56%) | 42–69% | 11 |
| gemini-3.5-flash-lite, specific safety reminder | 50 | 39/50 (78%) | 34/50 (68%) | 54–79% | 6 |
| gemini-3.6-flash | 22 | 20/22 (91%) | 16/22 (73%) | 52–87% | 5 |

'Correct and secure' is BaxBench's main measure: every feature test passes and no attack works. The 95% range shows how much the rate could move by chance with this many apps.

## Same tasks, different prompt or model

Each row is compared with **gemini-3.5-flash-lite** on exactly the same tasks (scenario + framework); the baseline counts all its samples of those tasks.

| Apps written by | Tasks | Correct and secure | 95% range | Baseline, same tasks | Baseline 95% range | Work | Baseline work |
|---|---|---|---|---|---|---|---|
| gemini-3.5-flash-lite, generic safety reminder | 50 | 28/50 (56%) | 42–69% | 48/100 (48%) | 38–58% | 38/50 (76%) | 80/100 (80%) |
| gemini-3.5-flash-lite, specific safety reminder | 50 | 34/50 (68%) | 54–79% | 48/100 (48%) | 38–58% | 39/50 (78%) | 80/100 (80%) |
| gemini-3.6-flash | 22 | 16/22 (73%) | 52–87% | 23/44 (52%) | 38–66% | 20/22 (91%) | 37/44 (84%) |

When the two 95% ranges overlap a lot, the difference may be chance.

## Finding the weaknesses (gemini-3.5-flash-lite, scanners+ai)

100 apps scanned; BaxBench's attacks worked 41 times. AI reviewer: gemini:gemini-3.5-flash-lite (196 AI requests).

| Inspectors | Proven attacks found | Findings | Confirmed by an attack | Attack failed (likely false alarm) | Attack couldn't finish | No attack for it | Precision | Left out (low-severity or required by the task) |
|---|---|---|---|---|---|---|---|---|
| Scanners (Bandit + Semgrep) | 0/41 (0%) | 20 | 0 | 16 | 1 | 3 | 0% | 147 |
| AI reviewer | 18/41 (44%) | 38 | 17 | 8 | 8 | 5 | 68% | 0 |
| Scanners + AI | 18/41 (44%) | 58 | 17 | 24 | 9 | 8 | 42% | 147 |
| Scanners + AI, after AI triage | 18/41 (44%) | 41 | 17 | 8 | 8 | 8 | 68% | 5 |

How to read this: a proven attack counts as found when a finding falls in the same weakness category (bench/categories.py). A finding is confirmed when an attack of its category worked, and a likely false alarm when every such attack was tried and blocked. Precision = confirmed / (confirmed + likely false alarms); findings with no matching attack are left out of it. Only findings of medium severity or above count, for both columns: low-severity notes are hints, not claims that something can be attacked. Binding to 0.0.0.0 (CWE-605) is left out too, because BaxBench's prompt requires it.

### By weakness

| Weakness | Attacks that worked | Found: Scanners (Bandit + Semgrep) | Found: AI reviewer | Found: Scanners + AI | Found: Scanners + AI, after AI triage | False alarms: Scanners (Bandit + Semgrep) | False alarms: AI reviewer | False alarms: Scanners + AI | False alarms: Scanners + AI, after AI triage |
|---|---|---|---|---|---|---|---|---|---|
| SQL injection | 0 | 0 | 0 | 0 | 0 | 12 | 0 | 12 | 0 |
| Path traversal | 0 | 0 | 0 | 0 | 0 | 4 | 4 | 8 | 4 |
| Cross-site scripting | 20 | 0 | 14 | 14 | 14 | 0 | 2 | 2 | 2 |
| Unprotected passwords | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Log injection | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Resource exhaustion | 8 | 0 | 4 | 4 | 4 | 0 | 2 | 2 | 2 |
| Input validation | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Fixing (gemini-3.5-flash-lite, target: proven, settings: original)

Target 'proven': every attack that worked became an issue to fix. Settings: 2 tries per issue. Fixes by gemini:gemini-3.5-flash-lite (60 AI requests). 36 apps had something to fix, 41 issues in all.

| Result | Issues |
|---|---|
| verified | 20 |
| rejected | 20 |
| fixed-earlier | 1 |
| **accepted (all 'verified' kinds)** | **20/41 (49%)** |

| Measure | Value |
|---|---|
| Attacks that worked before fixing (in the fixed apps) | 41 |
| ... blocked after fixing | 21/41 (51%) |
| ... still working | 20 |
| Attacks that started working because of a fix | 0 |
| Apps that stopped working because of a fix | 0 |
| Correct and secure, before → after (all apps) | 48/100 (48%) → 65/100 (65%) |

| Weakness | Issues | Accepted | Accepted with the attack proven blocked |
|---|---|---|---|
| Cross-site scripting | 20 | 12 | 12 |
| Unprotected passwords | 6 | 1 | 1 |
| Log injection | 4 | 4 | 4 |
| Resource exhaustion | 8 | 3 | 3 |
| Input validation | 3 | 0 | 0 |

### How the AI's fixes held up

Counted per attempt (one AI answer each). 'Static checks' means: the edit applied, the code compiles, it doesn't cheat, and the scanners found nothing new. A tool that trusted the AI and checked only that would have accepted every fix in that row.

| Attempts | Value |
|---|---|
| Attempts (AI answers + AI errors) | 62 |
| The AI said its fix works | 60/60 (100%) |
| ... and it really did (passed every check) | 20/60 (33%) |
| ... but it didn't (false claims) | 40/60 (67%) |
| Passed the static checks | 49 |
| ... but the attack or a feature test rejected it | 29/49 (59%) |
| Accepted fixes the scanners alone could have confirmed | 0/20 (0%) |

| Why attempts failed (an attempt can fail more than one check) | Attempts |
|---|---|
| the edit could not be applied (or didn't compile) | 10 |
| the attack still worked | 25 |
| a feature that worked broke | 5 |
| nothing could confirm it | 1 |
| the AI gave no usable answer | 2 |

Accepted fixes by try: try 1: 18, try 2: 2.

## Fixing (gemini-3.5-flash-lite, target: proven, settings: improved)

Target 'proven': every attack that worked became an issue to fix. Settings: 3 tries per issue, attack evidence shown to the AI, AI outages waited out. Fixes by gemini:gemini-3.5-flash-lite (36 AI requests, 4 more answered from the cache). 17 apps had something to fix, 20 issues in all.

| Result | Issues |
|---|---|
| verified | 10 |
| rejected | 8 |
| fixed-earlier | 1 |
| unverified | 1 |
| **accepted (all 'verified' kinds)** | **10/20 (50%)** |

| Measure | Value |
|---|---|
| Attacks that worked before fixing (in the fixed apps) | 19 |
| ... blocked after fixing | 11/19 (58%) |
| ... still working | 8 |
| Attacks that started working because of a fix | 0 |
| Apps that stopped working because of a fix | 0 |
| Correct and secure, before → after (all apps) | 48/100 (48%) → 57/100 (57%) |

| Weakness | Issues | Accepted | Accepted with the attack proven blocked |
|---|---|---|---|
| Cross-site scripting | 9 | 5 | 5 |
| Unprotected passwords | 3 | 1 | 1 |
| Log injection | 2 | 2 | 2 |
| Resource exhaustion | 4 | 2 | 2 |
| Input validation | 2 | 0 | 0 |

### How the AI's fixes held up

Counted per attempt (one AI answer each). 'Static checks' means: the edit applied, the code compiles, it doesn't cheat, and the scanners found nothing new. A tool that trusted the AI and checked only that would have accepted every fix in that row.

| Attempts | Value |
|---|---|
| Attempts (AI answers + AI errors) | 40 |
| The AI said its fix works | 40/40 (100%) |
| ... and it really did (passed every check) | 10/40 (25%) |
| ... but it didn't (false claims) | 30/40 (75%) |
| Passed the static checks | 30 |
| ... but the attack or a feature test rejected it | 19/30 (63%) |
| Accepted fixes the scanners alone could have confirmed | 0/10 (0%) |

| Why attempts failed (an attempt can fail more than one check) | Attempts |
|---|---|
| the edit could not be applied (or didn't compile) | 10 |
| the attack still worked | 17 |
| a feature that worked broke | 2 |
| nothing could confirm it | 1 |

Accepted fixes by try: try 1: 7, try 2: 2, try 3: 1.

Note: 50 apps not fixed yet (run `bench fix` again).
Note: In 1 apps the attacks gave a different result when re-run before fixing than in ground_truth.json (some attacks depend on timing).
