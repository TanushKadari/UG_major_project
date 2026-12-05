# Confidence model for findings

41 labelled findings from 36 apps (17 confirmed by an attack, 24 likely false alarms). Each app's findings are scored by a model trained on the other apps only. Small data: read these as a demonstration of the method.

| Score | Brier (lower is better) | AUC (0.5 = chance) |
|---|---|---|
| Learned model (cross-validated) | 0.136 | 0.71 |
| AI's confidence, calibrated (cross-validated) | 0.124 | 0.88 |
| AI's own confidence | 0.164 | 0.94 |
| Evidence level (Phase 2) | 0.225 | 0.83 |
| Base rate | 0.243 | 0.50 |

## Reliability: Learned model (cross-validated)

| Score range | Findings | Average score | Share real |
|---|---|---|---|
| 0.0–0.2 | 16 | 0.01 | 0.00 |
| 0.4–0.6 | 1 | 0.51 | 0.00 |
| 0.6–0.8 | 24 | 0.69 | 0.71 |

## Reliability: AI's confidence, calibrated (cross-validated)

| Score range | Findings | Average score | Share real |
|---|---|---|---|
| 0.0–0.2 | 16 | 0.04 | 0.00 |
| 0.4–0.6 | 5 | 0.58 | 0.00 |
| 0.6–0.8 | 20 | 0.67 | 0.85 |

## Reliability: AI's own confidence

| Score range | Findings | Average score | Share real |
|---|---|---|---|
| 0.0–0.2 | 16 | 0.02 | 0.00 |
| 0.8–1.0 | 25 | 0.94 | 0.68 |

## What the model learned (weights on standardised signals; + means more likely real)

| Signal | Weight |
|---|---|
| scanners | -0.41 |
| ai_found | +0.43 |
| ai_confidence | +0.79 |
| triage | +0.43 |
| rule_confidence | -0.43 |
| severity | +0.57 |
