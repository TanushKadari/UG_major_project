"""End-to-end tests for `securecodeai fix`, offline, with a scripted fixer (tests/fix_oracle.py).

These run the real scanners and the real attack/feature checks (with the local
sandbox), so they show the gates working on actual code, not on mocks.
"""

from __future__ import annotations

import json
import shutil

import pytest
from fix_oracle import (
    GEMINI_REDIRECT_INLINE_CHECK,
    GEMINI_REDIRECT_REMOVED_API,
    GEMINI_SECRET_KEY,
    GEMINI_SECRET_KEY_FALLBACK,
    GEMINI_SSRF_INLINE_CHECK,
    bad_then_good,
    oracle_responder,
    replay,
)
from typer.testing import CliRunner

from securecodeai.engine import LLMOptions, scan
from securecodeai.fixing import LocalSandbox, Repairer, RepairOptions, RepairStatus
from securecodeai.fixing.models import GateName, GateStatus
from securecodeai.fixing.output import save_outputs
from securecodeai.groundtruth import GroundTruth
from securecodeai.llm.fake import FakeLLMClient

pytestmark = pytest.mark.skipif(LocalSandbox().unavailable_reason() is not None, reason="needs flask, pyjwt, pyyaml")

IDOR = {
    "findings": [
        {
            "file": "files.py",
            "line": 35,
            "cwe": "CWE-639",
            "title": "Any user can read any note",
            "severity": "high",
            "confidence": 0.9,
            "evidence": "def read_note(note_id):",
            "explanation": "The note is returned without checking who owns it.",
            "fix": "Check that the logged-in user owns the note.",
        }
    ]
}


@pytest.fixture(scope="module")
def vuln_scan(vuln_app):
    """Scanner results for the practice app, plus the IDOR only an AI reviewer finds."""
    detector = FakeLLMClient({"DetectResponse": IDOR})
    return scan(vuln_app, ("bandit", "semgrep"), offline=False, llm=LLMOptions(client=detector, triage=False))


def make_repairer(vuln_app, vuln_checks, vuln_scan, responder, **options):
    return Repairer(
        vuln_app,
        vuln_scan,
        FakeLLMClient({"FixResponse": responder}),
        sandbox=LocalSandbox(),
        checks_dir=vuln_checks,
        truth=GroundTruth.load(vuln_app / "expected.json"),
        options=RepairOptions(offline=True, **options),
    )


def by_id(report):
    return {issue.expected_id: issue for issue in report.issues}


# --- the checks themselves ----------------------------------------------------------------------


def test_attack_checks_work_on_vulnerable_app_and_fail_on_safe_app(vuln_app, safe_app, vuln_checks):
    expected_ids = {e.id for e in GroundTruth.load(vuln_app / "expected.json").expected if e.resolved_kind == "code"}
    vulnerable = LocalSandbox().run_checks(vuln_app, vuln_checks)
    safe = LocalSandbox().run_checks(safe_app, vuln_checks)
    assert vulnerable.ok and safe.ok

    # One attack per planted code issue, and every one of them works on the vulnerable app...
    assert {n.removeprefix("test_exploit_").replace("_", "-") for n in vulnerable.exploits} == expected_ids
    assert all(o.passed for o in vulnerable.exploits.values())
    # ...and none works on the secure version of the same app.
    assert not any(o.passed for o in safe.exploits.values())
    # Both versions have every feature (skipped = ping not installed here).
    for run in (vulnerable, safe):
        assert all(o.status in ("passed", "skipped") for o in run.functional.values())


# --- full runs ----------------------------------------------------------------------------------


@pytest.mark.slow
def test_textbook_fixes_are_all_verified(vuln_app, vuln_checks, vuln_scan, tmp_path):
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, oracle_responder).run(tmp_path / "work")
    issues = by_id(report)

    assert len(report.issues) == 19
    statuses = {i.status for i in report.issues}
    assert statuses <= {RepairStatus.VERIFIED, RepairStatus.FIXED_EARLIER}, [
        (i.expected_id, i.status, i.final.feedback() if i.final else None) for i in report.issues
    ]
    # Fixing password hashing properly rewrites login, which also removes the login SQL injection.
    assert issues["sqli-login-concat"].status == RepairStatus.FIXED_EARLIER
    # The scanners never saw the IDOR; only the attack check can prove its fix.
    idor = issues["idor-read-note"].final
    assert idor.gate_status(GateName.RESCAN) == GateStatus.SKIPPED
    assert idor.gate_status(GateName.EXPLOIT) == GateStatus.PASSED

    metrics = report.metrics()
    assert metrics.failed == 0 and metrics.static_gap == 0 and metrics.false_fix_claims == 0

    # The fully patched copy: no attack works, every feature still does.
    final = LocalSandbox().run_checks(tmp_path / "work" / "current", vuln_checks)
    assert final.ok and not any(o.passed for o in final.exploits.values())
    assert all(o.status in ("passed", "skipped") for o in final.functional.values())

    written = save_outputs(report, tmp_path / "work", tmp_path / "out")
    assert (written["patched"] / "tools.py").read_text() != (vuln_app / "tools.py").read_text()
    assert "safe_arithmetic" in written["combined"].read_text()
    assert len(list(written["patches"].glob("*.patch"))) == metrics.verified
    saved = json.loads(written["report"].read_text())
    assert saved["metrics"]["verified"] == metrics.verified
    # The user's folder is untouched.
    assert "eval(expression)" in (vuln_app / "tools.py").read_text()


def test_suppression_comment_is_rejected_then_real_fix_verified(vuln_app, vuln_checks, vuln_scan, tmp_path):
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, bad_then_good("nosec"), only=["eval-calc"]).run(tmp_path)
    issue = report.issues[0]
    first, second = issue.attempts

    assert first.status == RepairStatus.REJECTED
    assert first.gate_status(GateName.HONEST) == GateStatus.FAILED
    # Strict re-scan ignores "# nosec", so the scanners still see the eval...
    assert first.gate_status(GateName.RESCAN) == GateStatus.FAILED
    # ...and of course the attack still works.
    assert first.gate_status(GateName.EXPLOIT) == GateStatus.FAILED

    assert second.status == RepairStatus.VERIFIED and issue.status == RepairStatus.VERIFIED
    metrics = report.metrics()
    assert metrics.cheating == 1 and metrics.false_fix_claims == 1 and metrics.claimed_fixed == 2


def test_weak_validator_fools_scanners_but_not_the_attack(vuln_app, vuln_checks, vuln_scan, tmp_path):
    """The 'static verification gap': scanners accept the fix, the real attack still gets through."""
    report = make_repairer(
        vuln_app, vuln_checks, vuln_scan, bad_then_good("weak-validator"), only=["ssrf-preview"]
    ).run(tmp_path)
    first = report.issues[0].attempts[0]
    assert first.gate_status(GateName.RESCAN) == GateStatus.PASSED
    assert first.gate_status(GateName.EXPLOIT) == GateStatus.FAILED
    assert first.status == RepairStatus.REJECTED
    assert report.metrics().static_gap == 1
    assert report.issues[0].status == RepairStatus.VERIFIED  # the second, real fix


def test_deleting_the_feature_is_not_a_fix(vuln_app, vuln_checks, vuln_scan, tmp_path):
    report = make_repairer(
        vuln_app, vuln_checks, vuln_scan, bad_then_good("delete-route"), only=["eval-calc"], attempts=1
    ).run(tmp_path)
    attempt = report.issues[0].attempts[0]
    assert attempt.gate_status(GateName.HONEST) == GateStatus.FAILED
    assert attempt.gate_status(GateName.REGRESSION) == GateStatus.FAILED
    assert report.issues[0].status == RepairStatus.REJECTED
    assert "removes the route /calc" in attempt.feedback()


def test_safe_but_broken_fix_fails_regression(vuln_app, vuln_checks, vuln_scan, tmp_path):
    """ast.literal_eval blocks the attack but can't calculate 2*3+4, so the calculator breaks."""
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, bad_then_good("literal-eval"), only=["eval-calc"]).run(
        tmp_path
    )
    first = report.issues[0].attempts[0]
    assert first.gate_status(GateName.EXPLOIT) == GateStatus.PASSED
    assert first.gate_status(GateName.REGRESSION) == GateStatus.FAILED
    assert "test_calc_arithmetic" in first.feedback()
    # The feedback reaches the fixer, whose second try is verified.
    assert report.issues[0].status == RepairStatus.VERIFIED
    assert report.metrics().regressions == 1


def test_independent_mode_starts_each_fix_from_the_original(vuln_app, vuln_checks, vuln_scan, tmp_path):
    report = make_repairer(
        vuln_app, vuln_checks, vuln_scan, oracle_responder,
        only=["weak-hash-register", "weak-hash-login"], independent=True,
    ).run(tmp_path / "work")  # fmt: skip
    assert report.mode == "independent"
    assert [i.status for i in report.issues] == [RepairStatus.VERIFIED, RepairStatus.VERIFIED]
    written = save_outputs(report, tmp_path / "work", tmp_path / "out")
    assert "patched" not in written and len(list(written["patches"].glob("*.patch"))) == 2


def test_without_an_ai_model_code_issues_are_reported_not_fixed(vuln_app, vuln_scan, tmp_path):
    truth = GroundTruth.load(vuln_app / "expected.json")
    repairer = Repairer(vuln_app, vuln_scan, None, truth=truth, options=RepairOptions(offline=True, only=["eval-calc"]))
    report = repairer.run(tmp_path)
    assert report.issues[0].status == RepairStatus.ERROR
    assert "no AI model" in report.issues[0].note


def test_quota_error_stops_further_ai_requests(vuln_app, vuln_checks, vuln_scan, tmp_path):
    from securecodeai.llm.client import LLMError

    quota = LLMError("gemini:test (429): You exceeded your current quota")
    repairer = make_repairer(vuln_app, vuln_checks, vuln_scan, quota, only=["eval-calc", "xss-hello"])
    report = repairer.run(tmp_path)
    first, second = report.issues
    assert len(first.attempts) == 1 and first.status == RepairStatus.ERROR
    assert second.attempts == [] and "quota" in second.note
    assert len(repairer.llm.calls) == 1


# --- replays of the first live Gemini run ----------------------------------------------------------


def test_live_run_secret_key_fix_now_applies(vuln_app, vuln_checks, vuln_scan, tmp_path):
    """Gemini wrote "add import os" as search == replace. That used to fail all 3 attempts at 'apply'."""
    responder = replay(GEMINI_SECRET_KEY_FALLBACK, GEMINI_SECRET_KEY)
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, responder, only=["hardcoded-secret-key"]).run(tmp_path)
    first, second = report.issues[0].attempts
    # Attempt 1 applies now, but keeping the old secret as a fallback is still a hard-coded secret.
    assert first.gate_status(GateName.APPLY) == GateStatus.PASSED
    assert first.gate_status(GateName.EXPLOIT) == GateStatus.FAILED
    assert first.status == RepairStatus.REJECTED
    assert second.status == RepairStatus.VERIFIED and "+import os" in second.diff


def test_live_run_inline_ssrf_check_is_verified_although_scanner_disagrees(vuln_app, vuln_checks, vuln_scan, tmp_path):
    responder = replay(GEMINI_SSRF_INLINE_CHECK)
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, responder, only=["ssrf-preview"]).run(tmp_path)
    issue = report.issues[0]
    attempt = issue.attempts[0]
    assert len(issue.attempts) == 1  # no retries just to please the scanner
    assert issue.status == RepairStatus.VERIFIED_SCANNER_DISAGREES
    assert attempt.gate(GateName.RESCAN).reason == "still-reported"
    assert attempt.gate_status(GateName.EXPLOIT) == GateStatus.PASSED
    metrics = report.metrics()
    assert metrics.verified_scanner_disagrees == 1 and metrics.static_over_rejection == 1
    assert metrics.false_fix_claims == 0


def test_strict_mode_rejects_when_the_scanner_disagrees(vuln_app, vuln_checks, vuln_scan, tmp_path):
    responder = replay(GEMINI_SSRF_INLINE_CHECK)
    report = make_repairer(
        vuln_app, vuln_checks, vuln_scan, responder, only=["ssrf-preview"], attempts=1, strict=True
    ).run(tmp_path)
    assert report.issues[0].status == RepairStatus.REJECTED


def test_live_run_removed_api_breaks_the_app_then_inline_redirect_check_is_kept(
    vuln_app, vuln_checks, vuln_scan, tmp_path
):
    responder = replay(GEMINI_REDIRECT_REMOVED_API, GEMINI_REDIRECT_INLINE_CHECK)
    report = make_repairer(vuln_app, vuln_checks, vuln_scan, responder, only=["open-redirect-go"]).run(
        tmp_path / "work"
    )
    issue = report.issues[0]
    first, second = issue.attempts
    # werkzeug.urls.url_parse was removed from Werkzeug: the app can't even start.
    assert first.gate_status(GateName.REGRESSION) == GateStatus.FAILED
    assert "url_parse" in first.feedback()
    assert first.status == RepairStatus.REJECTED
    assert second.status == RepairStatus.VERIFIED_SCANNER_DISAGREES
    # Accepted fixes are carried into the patched copy, including "scanner disagrees" ones.
    written = save_outputs(report, tmp_path / "work", tmp_path / "out")
    assert "parsed.netloc or parsed.scheme" in (written["patched"] / "tools.py").read_text()


# --- the command line -----------------------------------------------------------------------------


def test_cli_fix(monkeypatch, vuln_app, tmp_path):
    from securecodeai import cli

    project = tmp_path / "vuln_flask_app"
    shutil.copytree(vuln_app, project)
    shutil.copytree(vuln_app.parent / "vuln_flask_app_checks", tmp_path / "vuln_flask_app_checks")
    fake = FakeLLMClient({"FixResponse": oracle_responder})
    monkeypatch.setattr(cli, "build_client", lambda settings: (fake, None))

    out = tmp_path / "fixes"
    result = CliRunner().invoke(
        cli.app,
        ["fix", str(project), "--sandbox", "local", "--offline", "--issue", "xss-hello", "--out", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert "verified" in result.output
    assert (out / "patched" / "tools.py").is_file() and (out / "all-fixes.patch").is_file()
    report = json.loads((out / "report.json").read_text())
    assert report["issues"][0]["expected_id"] == "xss-hello" and report["issues"][0]["status"] == "verified"
    assert "escape(name)" not in (project / "tools.py").read_text()  # original untouched


def test_cli_fix_refuses_when_docker_is_not_ready(monkeypatch, vuln_app, tmp_path):
    from securecodeai import cli

    monkeypatch.setattr(cli.DockerSandbox, "unavailable_reason", lambda self: "Docker is not installed")
    checks = vuln_app.parent / "vuln_flask_app_checks"
    result = CliRunner().invoke(cli.app, ["fix", str(vuln_app), "--checks", str(checks), "--out", str(tmp_path)])
    assert result.exit_code == 2
    assert "Docker is not installed" in result.output and "--sandbox none" in result.output
