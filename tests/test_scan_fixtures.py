"""End-to-end tests: run the real scanners on the fixture apps."""

import shutil
import subprocess

import pytest

from securecodeai.engine import scan
from securecodeai.groundtruth import GroundTruth, evaluate
from securecodeai.models import Severity, ToolStatus
from securecodeai.scanners.semgrep_scanner import builtin_rules_dir
from securecodeai.utils import find_executable

CODE_TOOLS = ["bandit", "semgrep"]


@pytest.fixture(scope="module")
def vuln_code_result(vuln_app):
    return scan(vuln_app, CODE_TOOLS)


def test_code_scanners_run(vuln_code_result):
    assert all(t.status == ToolStatus.OK for t in vuln_code_result.tools), vuln_code_result.tools


def test_finds_every_statically_detectable_issue(vuln_app, vuln_code_result):
    truth = GroundTruth.load(vuln_app / "expected.json")
    evaluation = evaluate(vuln_code_result, truth, include_semantic=False)
    missed = [m.id for m in evaluation.missed]
    assert missed == [], f"missed: {missed}"


def test_semantic_issue_is_reported_as_missed(vuln_app, vuln_code_result):
    """The IDOR needs an LLM reviewer; static tools must not pretend to find it."""
    truth = GroundTruth.load(vuln_app / "expected.json")
    evaluation = evaluate(vuln_code_result, truth, include_semantic=True)
    assert [m.id for m in evaluation.missed] == ["idor-read-note"]


def test_tools_agree_on_sql_injection(vuln_code_result):
    sqli = [g for g in vuln_code_result.groups if g.cwe == "CWE-89"]
    assert len(sqli) == 2
    assert all(g.tools == ["bandit", "semgrep"] for g in sqli)


def test_safe_app_has_no_medium_or_higher_code_issues(safe_app):
    result = scan(safe_app, CODE_TOOLS)
    serious = result.groups_at_or_above(Severity.MEDIUM)
    assert serious == [], [(g.title, str(g.location)) for g in serious]


def test_scanning_a_single_file(vuln_app):
    result = scan(vuln_app / "tools.py", ["semgrep"])
    cwes = {g.cwe for g in result.groups}
    assert {"CWE-78", "CWE-95", "CWE-918", "CWE-79", "CWE-1336", "CWE-601"} <= cwes
    assert all(g.location.file == "tools.py" for g in result.groups)


def test_missing_tool_does_not_crash(vuln_app, monkeypatch):
    monkeypatch.setattr("securecodeai.scanners.semgrep_scanner.find_executable", lambda name: None)
    result = scan(vuln_app, CODE_TOOLS)
    status = {t.name: t.status for t in result.tools}
    assert status["semgrep"] == ToolStatus.SKIPPED
    assert status["bandit"] == ToolStatus.OK


def test_offline_mode_skips_network_tools(vuln_app):
    result = scan(vuln_app, ["deps", "packages"], offline=True)
    assert all(t.status == ToolStatus.SKIPPED for t in result.tools)


@pytest.mark.skipif(find_executable("semgrep") is None, reason="semgrep not installed")
def test_semgrep_rule_unit_tests(tmp_path):
    """Every custom rule has must-match / must-not-match examples in tests/rules."""
    exe = find_executable("semgrep")
    tests_dir = builtin_rules_dir().parents[3] / "tests" / "rules"
    if not tests_dir.exists():  # installed as a wheel, not from the repo
        pytest.skip("rule tests not available")
    proc = subprocess.run(
        [exe, "--test", "--metrics=off", "--config", str(builtin_rules_dir()), str(tests_dir)],
        capture_output=True,
        text=True,
        env={"SEMGREP_ENABLE_VERSION_CHECK": "0", "PATH": shutil.os.environ.get("PATH", "")},
        timeout=600,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]


@pytest.mark.network
def test_dependency_and_package_checks(vuln_app):
    result = scan(vuln_app, ["deps", "packages"])
    assert all(t.status == ToolStatus.OK for t in result.tools), result.tools
    vulnerable = {f.dependency.package.lower() for f in result.findings if f.rule_id == "vulnerable-dependency"}
    assert {"flask", "requests", "pyyaml", "jinja2"} <= vulnerable
    hallucinated = [f for f in result.findings if f.rule_id == "package-not-found"]
    assert [f.dependency.package for f in hallucinated] == ["flask-secure-auth-utils"]
    flask = next(f for f in result.findings if f.dependency and f.dependency.package.lower() == "flask")
    assert flask.dependency.fixed_version is not None
