"""Full scans with the AI reviewer switched on, using a scripted LLM (no network, no key)."""

import re

import pytest
from typer.testing import CliRunner

from securecodeai import cli
from securecodeai.engine import LLMOptions, scan
from securecodeai.groundtruth import GroundTruth, evaluate
from securecodeai.llm.fake import FakeLLMClient
from securecodeai.models import EvidenceLevel, ToolStatus

CODE_TOOLS = ["bandit", "semgrep"]

IDOR = {
    "file": "files.py",
    "line": 36,
    "cwe": "CWE-639",
    "title": "Any user can read any note",
    "severity": "high",
    "confidence": 0.85,
    "evidence": "note = get_note(note_id)",
    "explanation": "The note is returned without checking that it belongs to the logged-in user.",
    "fix": "Return 404 unless note.owner is the current user.",
}


def _triage_all_real(system, user):
    ids = re.findall(r"\[(F\d+)\]", user)
    return {"verdicts": [{"id": i, "verdict": "true_positive", "confidence": 0.9, "reason": "r"} for i in ids]}


@pytest.fixture(scope="module")
def llm_result(vuln_app):
    client = FakeLLMClient({"DetectResponse": {"findings": [IDOR]}, "TriageResponse": _triage_all_real})
    return scan(vuln_app, CODE_TOOLS, llm=LLMOptions(client=client))


def test_llm_runs_appear_in_tools(llm_result):
    status = {t.name: t.status for t in llm_result.tools}
    assert status["llm-review"] == ToolStatus.OK and status["llm-triage"] == ToolStatus.OK
    assert llm_result.llm is not None and llm_result.llm.requests == 2


def test_ai_reviewer_closes_the_idor_gap(vuln_app, llm_result):
    evaluation = evaluate(llm_result, GroundTruth.load(vuln_app / "expected.json"))
    assert evaluation.missed == []
    idor = next(m for m in evaluation.matches if m.expected_id == "idor-read-note")
    assert idor.tools == ["llm-review"]


def test_every_issue_has_evidence_and_signals(llm_result):
    assert all(g.evidence is not None and g.signals for g in llm_result.groups)
    idor = next(g for g in llm_result.groups if g.cwe == "CWE-639")
    assert idor.evidence == EvidenceLevel.WEAK  # only the LLM says so: needs verification
    scanner_issues = [g for g in llm_result.groups if g.signals["n_static_tools"]]
    assert all(g.evidence == EvidenceLevel.STRONG for g in scanner_issues)  # every one confirmed by triage


def test_static_scan_still_gets_evidence_levels(vuln_app):
    result = scan(vuln_app, CODE_TOOLS)
    levels = {g.evidence for g in result.groups}
    assert levels <= {EvidenceLevel.STRONG, EvidenceLevel.MODERATE}
    assert result.llm is None


def test_no_key_skips_ai_but_scan_continues(vuln_app):
    result = scan(vuln_app, CODE_TOOLS, llm=LLMOptions(client=None, unavailable="no Gemini API key"))
    status = {t.name: (t.status, t.message) for t in result.tools}
    assert status["llm-review"] == (ToolStatus.SKIPPED, "no Gemini API key")
    assert status["llm-triage"][0] == ToolStatus.SKIPPED
    assert status["bandit"][0] == ToolStatus.OK and len(result.groups) > 10


def test_offline_skips_cloud_llm(vuln_app):
    client = FakeLLMClient({})
    result = scan(vuln_app, ["bandit"], offline=True, llm=LLMOptions(client=client))
    status = {t.name: t.status for t in result.tools}
    assert status["llm-review"] == ToolStatus.SKIPPED and status["llm-triage"] == ToolStatus.SKIPPED
    assert client.calls == []


def test_detect_only_mode(vuln_app):
    client = FakeLLMClient({"DetectResponse": {"findings": []}})
    result = scan(vuln_app, ["bandit"], llm=LLMOptions(client=client, triage=False))
    assert "llm-triage" not in {t.name for t in result.tools}
    assert [call[0] for call in client.calls] == ["DetectResponse"]


def test_json_report_includes_llm_fields(llm_result):
    data = llm_result.model_dump(mode="json")
    assert data["llm"]["model_version"] == "fake-model-001"
    group = data["groups"][0]
    assert {"evidence", "signals", "llm_verdict", "llm_reason"} <= set(group)


# --- CLI --------------------------------------------------------------------

runner = CliRunner()


def test_llm_check_without_key(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.delenv("SCAI_LLM_PROVIDER", raising=False)
    result = runner.invoke(cli.app, ["llm", "check"])
    assert result.exit_code == 1 and "GEMINI_API_KEY" in result.output


def test_llm_check_success(monkeypatch):
    fake = FakeLLMClient({"PingResponse": {"status": "ok"}})
    monkeypatch.setattr(cli, "build_client", lambda settings: (fake, None))
    result = runner.invoke(cli.app, ["llm", "check"])
    assert result.exit_code == 0 and "Success" in result.output


def test_scan_with_llm_flag_and_no_key(monkeypatch, vuln_app):
    monkeypatch.setattr(cli, "build_client", lambda settings: (None, "no Gemini API key"))
    result = runner.invoke(cli.app, ["scan", str(vuln_app), "--tools", "bandit", "--llm"])
    assert result.exit_code == 0
    assert "no Gemini API key" in result.output
