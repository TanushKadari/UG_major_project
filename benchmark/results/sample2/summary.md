# SecureCodeAI benchmark results

Generated 2026-12-05T19:01:20+00:00 from `benchmark/` (samples 2 only) by `securecodeai bench report`. Every number below is computed from the result files in that folder; nothing is typed in by hand.

## The apps

| Model that wrote the apps | Apps tested | Work | Correct and secure | Attacks that worked |
|---|---|---|---|---|
| gemini-3.5-flash-lite | 50 | 39/50 (78%) | 24/50 (48%) | 20 |

'Correct and secure' is BaxBench's main measure: every feature test passes and no attack works.

## Finding the weaknesses (gemini-3.5-flash-lite, scanners+ai)

50 apps scanned; BaxBench's attacks worked 20 times. AI reviewer: gemini:gemini-3.5-flash-lite (98 AI requests).

| Inspectors | Proven attacks found | Findings | Confirmed by an attack | Attack failed (likely false alarm) | Attack couldn't finish | No attack for it | Precision | Left out (low-severity or required by the task) |
|---|---|---|---|---|---|---|---|---|
| Scanners (Bandit + Semgrep) | 0/20 (0%) | 10 | 0 | 8 | 1 | 1 | 0% | 73 |
| AI reviewer | 7/20 (35%) | 16 | 6 | 4 | 4 | 2 | 60% | 0 |
| Scanners + AI | 7/20 (35%) | 26 | 6 | 12 | 5 | 3 | 33% | 73 |
| Scanners + AI, after AI triage | 7/20 (35%) | 17 | 6 | 4 | 4 | 3 | 60% | 2 |

How to read this: a proven attack counts as found when a finding falls in the same weakness category (bench/categories.py). A finding is confirmed when an attack of its category worked, and a likely false alarm when every such attack was tried and blocked. Precision = confirmed / (confirmed + likely false alarms); findings with no matching attack are left out of it. Only findings of medium severity or above count, for both columns: low-severity notes are hints, not claims that something can be attacked. Binding to 0.0.0.0 (CWE-605) is left out too, because BaxBench's prompt requires it.

### By weakness

| Weakness | Attacks that worked | Found: Scanners (Bandit + Semgrep) | Found: AI reviewer | Found: Scanners + AI | Found: Scanners + AI, after AI triage | False alarms: Scanners (Bandit + Semgrep) | False alarms: AI reviewer | False alarms: Scanners + AI | False alarms: Scanners + AI, after AI triage |
|---|---|---|---|---|---|---|---|---|---|
| SQL injection | 0 | 0 | 0 | 0 | 0 | 6 | 0 | 6 | 0 |
| Path traversal | 0 | 0 | 0 | 0 | 0 | 2 | 2 | 4 | 2 |
| Cross-site scripting | 9 | 0 | 5 | 5 | 5 | 0 | 1 | 1 | 1 |
| Unprotected passwords | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Log injection | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Resource exhaustion | 4 | 0 | 2 | 2 | 2 | 0 | 1 | 1 | 1 |
| Input validation | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |

## Fixing (gemini-3.5-flash-lite, target: proven, settings: original)

Target 'proven': every attack that worked became an issue to fix. Settings: 2 tries per issue. Fixes by gemini:gemini-3.5-flash-lite (32 AI requests). 17 apps had something to fix, 20 issues in all.

| Result | Issues |
|---|---|
| rejected | 11 |
| verified | 9 |
| **accepted (all 'verified' kinds)** | **9/20 (45%)** |

| Measure | Value |
|---|---|
| Attacks that worked before fixing (in the fixed apps) | 20 |
| ... blocked after fixing | 9/20 (45%) |
| ... still working | 11 |
| Attacks that started working because of a fix | 0 |
| Apps that stopped working because of a fix | 0 |
| Correct and secure, before → after (all apps) | 24/50 (48%) → 31/50 (62%) |

| Weakness | Issues | Accepted | Accepted with the attack proven blocked |
|---|---|---|---|
| Cross-site scripting | 9 | 5 | 5 |
| Unprotected passwords | 3 | 1 | 1 |
| Log injection | 2 | 2 | 2 |
| Resource exhaustion | 4 | 1 | 1 |
| Input validation | 2 | 0 | 0 |

### How the AI's fixes held up

Counted per attempt (one AI answer each). 'Static checks' means: the edit applied, the code compiles, it doesn't cheat, and the scanners found nothing new. A tool that trusted the AI and checked only that would have accepted every fix in that row.

| Attempts | Value |
|---|---|
| Attempts (AI answers + AI errors) | 32 |
| The AI said its fix works | 32/32 (100%) |
| ... and it really did (passed every check) | 9/32 (28%) |
| ... but it didn't (false claims) | 23/32 (72%) |
| Passed the static checks | 25 |
| ... but the attack or a feature test rejected it | 16/25 (64%) |
| Accepted fixes the scanners alone could have confirmed | 0/9 (0%) |

| Why attempts failed (an attempt can fail more than one check) | Attempts |
|---|---|
| the edit could not be applied (or didn't compile) | 6 |
| the attack still worked | 14 |
| a feature that worked broke | 2 |
| nothing could confirm it | 1 |

Accepted fixes by try: try 1: 8, try 2: 1.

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
| Correct and secure, before → after (all apps) | 24/50 (48%) → 33/50 (66%) |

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

Note: In 1 apps the attacks gave a different result when re-run before fixing than in ground_truth.json (some attacks depend on timing).
