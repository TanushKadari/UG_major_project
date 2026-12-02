"""Correlation: how much evidence supports each issue?

After grouping, every issue gets an **evidence level** and the raw
**signals** behind it.

| Level      | Rule                                                                  |
|------------|-----------------------------------------------------------------------|
| confirmed  | dependency fact from a database (known CVE, package not on PyPI)      |
| strong     | at least two independent sources agree (2 scanners, or 1 scanner plus  |
|            | the LLM reviewer or a true-positive LLM triage verdict)               |
| moderate   | one scanner, not contradicted                                         |
| weak       | only the LLM reviewer says so (needs verification)                    |
| disputed   | a scanner flagged it, but LLM triage judged it a false positive with  |
|            | confidence >= 0.7                                                     |

Why a label and not a probability: an honest probability ("87% likely real")
needs labelled data to calibrate against. Phase 4 produces that data (did the
exploit work?) and Phase 5 trains a small model on these `signals` to turn
them into calibrated probabilities. Until then, a transparent rule is more
defensible than invented numbers.

Safety rule: an LLM verdict can lower an issue to "disputed" but can never
remove it. Scanned code may contain text that tries to talk the LLM out of
reporting a bug (indirect prompt injection), so the scanner finding always
stays visible.
"""

from __future__ import annotations

from securecodeai.llm.schemas import TriageVerdict
from securecodeai.models import EvidenceLevel, Finding, FindingGroup, FindingKind
from securecodeai.scanners.llm_reviewer import LLM_TOOL

FACTUAL_RULES = {"vulnerable-dependency", "package-not-found", "version-not-found"}
DISPUTE_CONFIDENCE = 0.7
SUPPORT_CONFIDENCE = 0.5
_RULE_CONFIDENCE_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}


def _rule_confidence(members: list[Finding]) -> str | None:
    labels = [
        (m.tool_confidence or "").upper()
        for m in members
        if m.tool != LLM_TOOL and (m.tool_confidence or "").upper() in _RULE_CONFIDENCE_ORDER
    ]
    return max(labels, key=_RULE_CONFIDENCE_ORDER.__getitem__) if labels else None


def _llm_confidence(members: list[Finding]) -> float | None:
    values = []
    for m in members:
        if m.tool == LLM_TOOL:
            try:
                values.append(float(m.tool_confidence or ""))
            except ValueError:
                continue
    return max(values) if values else None


def evidence_level(group: FindingGroup, members: list[Finding], verdict: TriageVerdict | None) -> EvidenceLevel:
    if group.kind == FindingKind.DEPENDENCY:
        if any(m.rule_id in FACTUAL_RULES for m in members):
            return EvidenceLevel.CONFIRMED
        return EvidenceLevel.MODERATE

    static_tools = {m.tool for m in members if m.tool != LLM_TOOL}
    llm_detected = any(m.tool == LLM_TOOL for m in members)
    if not static_tools:
        return EvidenceLevel.WEAK

    if (
        verdict is not None
        and verdict.verdict == "false_positive"
        and verdict.confidence >= DISPUTE_CONFIDENCE
        and not llm_detected  # the reviewer independently found it: conflicting LLM signals, don't dispute
    ):
        return EvidenceLevel.DISPUTED

    sources = len(static_tools) + int(llm_detected)
    if verdict is not None and verdict.verdict == "true_positive" and verdict.confidence >= SUPPORT_CONFIDENCE:
        sources += 1
    return EvidenceLevel.STRONG if sources >= 2 else EvidenceLevel.MODERATE


def correlate(
    groups: list[FindingGroup],
    findings: list[Finding],
    verdicts: dict[str, TriageVerdict] | None = None,
) -> list[FindingGroup]:
    verdicts = verdicts or {}
    by_fingerprint = {f.fingerprint: f for f in findings}
    result = []
    for group in groups:
        members = [by_fingerprint[fp] for fp in group.fingerprints if fp in by_fingerprint]
        verdict = verdicts.get(group.group_id)
        static_tools = sorted({m.tool for m in members if m.tool != LLM_TOOL})
        signals = {
            "static_tools": static_tools,
            "n_static_tools": len(static_tools),
            "llm_detected": any(m.tool == LLM_TOOL for m in members),
            "llm_detect_confidence": _llm_confidence(members),
            "triage_verdict": verdict.verdict if verdict else None,
            "triage_confidence": verdict.confidence if verdict else None,
            "rule_confidence": _rule_confidence(members),
            "severity": group.severity.value,
            "cwe_family": group.family,
        }
        result.append(
            group.model_copy(
                update={
                    "evidence": evidence_level(group, members, verdict),
                    "signals": signals,
                    "llm_verdict": verdict.verdict if verdict else None,
                    "llm_verdict_confidence": verdict.confidence if verdict else None,
                    "llm_reason": verdict.reason if verdict else None,
                }
            )
        )
    return result
