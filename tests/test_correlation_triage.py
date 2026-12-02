"""Evidence levels and LLM triage."""

import re

from securecodeai.correlation import correlate
from securecodeai.grouping import group_findings
from securecodeai.llm.client import LLMError
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.llm.schemas import TriageVerdict
from securecodeai.models import DependencyInfo, EvidenceLevel, Finding, FindingKind, Location, Severity, ToolStatus
from securecodeai.triage import triage_groups


def _code(tool, cwe, line, file="app.py", confidence="HIGH"):
    return Finding(
        tool=tool,
        rule_id=f"{tool}-rule",
        title="t",
        message=f"{tool} says so",
        severity=Severity.HIGH,
        tool_confidence=confidence,
        cwe=cwe,
        location=Location(file=file, start_line=line, end_line=line),
    )


def _dep(rule):
    return Finding(
        tool="pip-audit",
        rule_id=rule,
        kind=FindingKind.DEPENDENCY,
        title="dep",
        message="",
        severity=Severity.MEDIUM,
        location=Location(file="requirements.txt", start_line=1),
        dependency=DependencyInfo(package="flask"),
    )


def _levels(findings, verdict_for=None):
    groups = group_findings(findings)
    verdicts = {}
    if verdict_for:
        for group in groups:
            if group.location.start_line in verdict_for:
                kind, confidence = verdict_for[group.location.start_line]
                verdicts[group.group_id] = TriageVerdict(id="x", verdict=kind, confidence=confidence, reason="r")
    return {g.location.start_line: g for g in correlate(groups, findings, verdicts)}


def test_two_scanners_agree_is_strong():
    result = _levels([_code("bandit", "CWE-89", 10), _code("semgrep", "CWE-89", 10)])
    assert result[10].evidence == EvidenceLevel.STRONG
    assert result[10].signals["n_static_tools"] == 2


def test_one_scanner_is_moderate():
    assert _levels([_code("bandit", "CWE-489", 5)])[5].evidence == EvidenceLevel.MODERATE


def test_one_scanner_plus_llm_reviewer_is_strong():
    result = _levels([_code("semgrep", "CWE-89", 10), _code("llm-review", "CWE-89", 11, confidence="0.9")])
    assert result[10].evidence == EvidenceLevel.STRONG
    assert result[10].signals["llm_detected"] is True and result[10].signals["llm_detect_confidence"] == 0.9


def test_one_scanner_plus_true_positive_triage_is_strong():
    result = _levels([_code("semgrep", "CWE-918", 7)], {7: ("true_positive", 0.9)})
    assert result[7].evidence == EvidenceLevel.STRONG and result[7].llm_verdict == "true_positive"


def test_llm_only_is_weak():
    assert _levels([_code("llm-review", "CWE-639", 30, confidence="0.8")])[30].evidence == EvidenceLevel.WEAK


def test_confident_false_positive_is_disputed_but_kept():
    result = _levels([_code("bandit", "CWE-502", 3)], {3: ("false_positive", 0.9)})
    assert result[3].evidence == EvidenceLevel.DISPUTED
    assert result[3].llm_reason == "r"  # still reported, with the reason, never deleted


def test_unsure_false_positive_does_not_dispute():
    result = _levels([_code("bandit", "CWE-502", 3)], {3: ("false_positive", 0.5)})
    assert result[3].evidence == EvidenceLevel.MODERATE


def test_dependency_facts_are_confirmed_heuristics_moderate():
    assert _levels([_dep("vulnerable-dependency")])[1].evidence == EvidenceLevel.CONFIRMED
    assert _levels([_dep("very-new-package")])[1].evidence == EvidenceLevel.MODERATE


def _triage_reply(system, user):
    verdicts = []
    for issue_id, line in re.findall(r"\[(F\d+)\] \S+ line (\d+)", user):
        verdict = "false_positive" if line == "3" else "true_positive"
        verdicts.append({"id": issue_id, "verdict": verdict, "confidence": 0.9, "reason": "r"})
    return {"verdicts": verdicts}


def test_triage_sends_scanner_issues_and_maps_verdicts(tmp_path):
    (tmp_path / "app.py").write_text("\n".join(f"line {n}" for n in range(1, 21)))
    findings = [
        _code("bandit", "CWE-502", 3),
        _code("semgrep", "CWE-89", 10),
        _code("llm-review", "CWE-639", 18, confidence="0.7"),  # LLM-only: not triaged
        _dep("vulnerable-dependency"),  # facts: not triaged
    ]
    groups = group_findings(findings)
    client = FakeLLMClient({"TriageResponse": _triage_reply})
    outcome = triage_groups(client, tmp_path, groups, findings)

    assert outcome.run.status == ToolStatus.OK and outcome.run.findings == 2
    by_line = {g.location.start_line: outcome.verdicts.get(g.group_id) for g in groups}
    assert by_line[3].verdict == "false_positive" and by_line[10].verdict == "true_positive"
    assert by_line[18] is None and by_line[1] is None
    _, system, user = client.calls[0]
    assert "bandit says so" in user and '<file path="app.py">' in user
    assert "llm-review says so" not in user  # triage judges the scanners, not the reviewer


def test_triage_reports_missing_verdicts(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n" * 12)
    findings = [_code("bandit", "CWE-502", 3), _code("semgrep", "CWE-89", 10)]
    one_verdict = {"verdicts": [{"id": "F1", "verdict": "uncertain", "confidence": 0.4, "reason": "r"}]}
    client = FakeLLMClient({"TriageResponse": one_verdict})
    outcome = triage_groups(client, tmp_path, group_findings(findings), findings)
    assert len(outcome.verdicts) == 1 and "1 issue(s) got no verdict" in outcome.run.message


def test_triage_failure_is_reported_not_raised(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n" * 5)
    findings = [_code("bandit", "CWE-502", 3)]
    client = FakeLLMClient({"TriageResponse": LLMError("quota")})
    outcome = triage_groups(client, tmp_path, group_findings(findings), findings)
    assert outcome.run.status == ToolStatus.FAILED and outcome.verdicts == {}


def test_triage_uses_snippets_for_big_files(tmp_path):
    (tmp_path / "app.py").write_text("\n".join(f"line {n}" for n in range(1, 2001)))
    findings = [_code("bandit", "CWE-502", 1000)]
    client = FakeLLMClient({"TriageResponse": {"verdicts": []}})
    triage_groups(client, tmp_path, group_findings(findings), findings, max_chars=2000)
    user = client.calls[0][2]
    assert 'lines="985-1015"' in user and "line 1 \n" not in user
