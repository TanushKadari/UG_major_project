"""Phase 5d: a learned confidence score for findings, and how trustworthy it is.

Each finding carries `signals` (how many scanners reported it, whether the AI reviewer
found it and how sure it said it was, the AI triage's verdict, the rule's confidence, the
severity). BaxBench's attacks label some findings: confirmed (an attack of that kind
worked) or a likely false alarm (every such attack was blocked). From those labels this
fits a small logistic regression that turns the signals into P(the finding is real).

It is judged honestly:

* **Cross-validated by app.** Each app's findings are scored by a model trained on the
  other apps only, so no app grades its own model.
* **Against simple alternatives:** the base rate (same score for everything), the
  evidence level from Phase 2, and the AI's own stated confidence.
* **Brier score** (lower is better; 0.25 is a coin flip at a 50/50 base rate), **AUC**
  (how often a real finding scores above a false one; 0.5 is chance), and a reliability
  table: of the findings scored around 70%, were about 70% real?

The data set is small (tens of labelled findings), so the numbers are a demonstration of
the method; the report says so. Plain numpy, no extra dependency.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import numpy as np

from securecodeai.bench.evaluate import DETECTION_FILE, SCAN_FILE
from securecodeai.bench.generate import iter_apps

FEATURES = (
    "scanners",  # how many static tools reported it (0-2)
    "ai_found",  # the AI reviewer reported it (0/1)
    "ai_confidence",  # the reviewer's stated confidence (0 if it didn't report it)
    "triage",  # + confidence if the triage said real, - if it said false alarm, 0 if not judged
    "rule_confidence",  # the scanner rule's own confidence: 0 none, 1 low, 2 medium, 3 high
    "severity",  # 1 low .. 4 critical
)
RULE_CONFIDENCE = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}
SEVERITY = {"low": 1, "medium": 2, "high": 3, "critical": 4}
EVIDENCE_SCORE = {"confirmed": 0.9, "strong": 0.75, "moderate": 0.5, "weak": 0.3, "disputed": 0.1}


@dataclass
class Example:
    app: str
    label: int
    features: list[float]
    evidence: str
    ai_own: float  # what the AI itself said, as a probability (0.5 when it said nothing)


def features_of(signals: dict) -> list[float]:
    triage = signals.get("triage_verdict")
    triage_conf = float(signals.get("triage_confidence") or 0)
    signed = triage_conf if triage == "true_positive" else -triage_conf if triage == "false_positive" else 0.0
    return [
        float(signals.get("n_static_tools") or 0),
        1.0 if signals.get("llm_detected") else 0.0,
        float(signals.get("llm_detect_confidence") or 0) if signals.get("llm_detected") else 0.0,
        signed,
        float(RULE_CONFIDENCE.get(str(signals.get("rule_confidence") or "").upper(), 0)),
        float(SEVERITY.get(str(signals.get("severity") or "").lower(), 2)),
    ]


def ai_own_probability(signals: dict) -> float:
    triage = signals.get("triage_verdict")
    conf = signals.get("triage_confidence")
    if triage in ("true_positive", "false_positive") and conf is not None:
        return float(conf) if triage == "true_positive" else 1 - float(conf)
    if signals.get("llm_detected") and signals.get("llm_detect_confidence") is not None:
        return float(signals["llm_detect_confidence"])
    return 0.5


def collect_examples(roots: list[Path]) -> list[Example]:
    """Labelled findings (confirmed / likely false alarm, medium severity and up) from every
    scanned app. Copies made by `bench inject` are skipped: they repeat their originals."""
    examples = []
    for root in roots:
        for app in iter_apps(root):
            if app.meta.get("injection"):
                continue
            detection, scan_data = app.read_json(DETECTION_FILE), app.read_json(SCAN_FILE)
            if not detection or not scan_data or not detection.get("complete", True):
                continue
            groups = scan_data.get("groups", [])
            findings = detection.get("findings", [])
            if len(groups) != len(findings):
                continue  # saved by a different version; can't pair them safely
            for group, finding in zip(groups, findings, strict=True):
                if finding.get("verdict") not in ("true", "false") or not finding.get("counted", True):
                    continue
                if group.get("cwe") != finding.get("cwe"):
                    continue
                signals = group.get("signals") or {}
                examples.append(
                    Example(
                        app=str(app.folder),
                        label=1 if finding["verdict"] == "true" else 0,
                        features=features_of(signals),
                        evidence=str(group.get("evidence") or "moderate"),
                        ai_own=ai_own_probability(signals),
                    )
                )
    return examples


def fit(x: np.ndarray, y: np.ndarray, l2: float = 1.0, steps: int = 3000, rate: float = 0.1):
    """L2-regularised logistic regression on standardised features (plain gradient descent)."""
    mean, std = x.mean(axis=0), x.std(axis=0)
    std[std == 0] = 1.0
    z = (x - mean) / std
    w, b = np.zeros(z.shape[1]), 0.0
    n = len(y)
    for _ in range(steps):
        p = 1 / (1 + np.exp(-(z @ w + b)))
        w -= rate * (z.T @ (p - y) / n + l2 * w / n)
        b -= rate * float(np.mean(p - y))
    return w, b, mean, std


def predict(model, x: np.ndarray) -> np.ndarray:
    w, b, mean, std = model
    return 1 / (1 + np.exp(-(((x - mean) / std) @ w + b)))


def brier(p: np.ndarray, y: np.ndarray) -> float:
    return float(np.mean((p - y) ** 2))


def auc(p: np.ndarray, y: np.ndarray) -> float | None:
    pos, neg = p[y == 1], p[y == 0]
    if not len(pos) or not len(neg):
        return None
    wins = sum((a > b) + 0.5 * (a == b) for a in pos for b in neg)
    return float(wins / (len(pos) * len(neg)))


def reliability(p: np.ndarray, y: np.ndarray, bins: int = 5) -> list[dict]:
    edges = np.linspace(0, 1, bins + 1)
    rows = []
    for low, high in zip(edges[:-1], edges[1:], strict=True):
        mask = (p >= low) & ((p < high) | (high == 1.0))
        if mask.any():
            rows.append(
                {
                    "range": f"{low:.1f}–{high:.1f}",
                    "findings": int(mask.sum()),
                    "average_score": round(float(p[mask].mean()), 3),
                    "share_real": round(float(y[mask].mean()), 3),
                }
            )
    return rows


def evaluate(examples: list[Example]) -> dict:
    if len(examples) < 6 or len({e.label for e in examples}) < 2:
        return {"examples": len(examples), "error": "too few labelled findings (need both real ones and false alarms)"}
    x = np.array([e.features for e in examples], dtype=float)
    y = np.array([e.label for e in examples], dtype=float)
    apps = np.array([e.app for e in examples])
    ai_own = np.array([e.ai_own for e in examples])
    # The AI's own score on a log-odds scale: calibrating it (Platt scaling) keeps its order
    # and fixes how sure it sounds.
    ai_logit = np.log(np.clip(ai_own, 0.02, 0.98) / (1 - np.clip(ai_own, 0.02, 0.98))).reshape(-1, 1)

    def leave_one_app_out(inputs: np.ndarray) -> np.ndarray:
        out = np.zeros(len(y))
        for app in np.unique(apps):
            held = apps == app
            train = ~held
            if len(set(y[train])) < 2:
                out[held] = y[train].mean()
                continue
            out[held] = predict(fit(inputs[train], y[train]), inputs[held])
        return out

    cross = leave_one_app_out(x)
    calibrated = leave_one_app_out(ai_logit)
    base = np.full(len(y), float(y.mean()))  # one score for everything: ranks nothing (AUC 0.5)
    evidence = np.array([EVIDENCE_SCORE.get(e.evidence, 0.5) for e in examples])
    scores = {
        "Learned model (cross-validated)": cross,
        "AI's confidence, calibrated (cross-validated)": calibrated,
        "AI's own confidence": ai_own,
        "Evidence level (Phase 2)": evidence,
        "Base rate": base,
    }
    full = fit(x, y)
    return {
        "examples": len(y),
        "real": int(y.sum()),
        "false_alarms": int(len(y) - y.sum()),
        "apps": int(len(np.unique(apps))),
        "features": list(FEATURES),
        "weights": {name: round(float(w), 3) for name, w in zip(FEATURES, full[0], strict=True)},
        "methods": {
            name: {
                "brier": round(brier(p, y), 3),
                "auc": None if (a := auc(p, y)) is None else round(a, 3),
                "reliability": reliability(p, y),
            }
            for name, p in scores.items()
        },  # fmt: skip
    }


def markdown(result: dict) -> str:
    out = ["# Confidence model for findings", ""]
    if "error" in result:
        return "\n".join(out + [f"Not enough data yet: {result['error']} ({result['examples']} found).", ""])
    out += [
        f"{result['examples']} labelled findings from {result['apps']} apps ({result['real']} confirmed by an attack, "
        f"{result['false_alarms']} likely false alarms). Each app's findings are scored by a model trained on the "
        "other apps only. Small data: read these as a demonstration of the method.",
        "",
        "| Score | Brier (lower is better) | AUC (0.5 = chance) |",
        "|---|---|---|",
    ]
    for name, m in result["methods"].items():
        area = "-" if m["auc"] is None else f"{m['auc']:.2f}"
        out.append(f"| {name} | {m['brier']:.3f} | {area} |")
    for name in (
        "Learned model (cross-validated)",
        "AI's confidence, calibrated (cross-validated)",
        "AI's own confidence",
    ):
        out += ["", f"## Reliability: {name}", "", "| Score range | Findings | Average score | Share real |",
                "|---|---|---|---|"]  # fmt: skip
        for row in result["methods"][name]["reliability"]:
            out.append(f"| {row['range']} | {row['findings']} | {row['average_score']:.2f} | {row['share_real']:.2f} |")
    out += ["", "## What the model learned (weights on standardised signals; + means more likely real)", "",
            "| Signal | Weight |", "|---|---|"]  # fmt: skip
    out += [f"| {name} | {w:+.2f} |" for name, w in result["weights"].items()]
    return "\n".join(out) + "\n"


def write(roots: list[Path], out_dir: Path) -> dict:
    result = evaluate(collect_examples(roots))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "confidence.json").write_text(json.dumps(result, indent=2), encoding="utf-8")
    (out_dir / "confidence.md").write_text(markdown(result), encoding="utf-8")
    return result
