"""Scan reports as files: SARIF 2.1.0 and a one-page HTML report (export.py), and the CLI flags."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from typer.testing import CliRunner

from securecodeai.cli import app
from securecodeai.export import to_html, to_json, to_sarif
from securecodeai.grouping import group_findings
from securecodeai.models import Finding, Location, ScanResult, Severity, ToolRun, ToolStatus

FIXTURES = Path(__file__).parent / "fixtures"


def finding(tool, rule, cwe, line, severity=Severity.HIGH, message="bad thing", file="app.py", fix=None):
    return Finding(
        tool=tool,
        rule_id=rule,
        title="SQL injection" if cwe == "CWE-89" else "Problem",
        message=message,
        severity=severity,
        cwe=cwe,
        location=Location(file=file, start_line=line, end_line=line),
        fix=fix,
    )


def result_with(findings, tools=None):
    return ScanResult(
        target="/tmp/x",
        started_at=datetime(2026, 12, 9, 4, 0, tzinfo=timezone.utc),
        duration_s=1.5,
        tools=tools
        or [
            ToolRun(name="bandit", status=ToolStatus.OK, version="1.9", findings=1),
            ToolRun(name="semgrep", status=ToolStatus.OK, version="1.1", findings=1),
            ToolRun(name="pip-audit", status=ToolStatus.SKIPPED, message="offline mode"),
        ],
        findings=findings,
        groups=group_findings(findings),
    )


def test_sarif_has_one_result_per_issue_with_its_rule_and_place():
    found = [
        finding("bandit", "B608", "CWE-89", 10, fix="use parameters"),
        finding("semgrep", "scai-sqli", "CWE-89", 10),
        finding("bandit", "B105", "CWE-798", 3, Severity.LOW, file="config.py"),
    ]
    sarif = to_sarif(result_with(found))
    assert sarif["version"] == "2.1.0" and sarif["$schema"].endswith("sarif-2.1.0.json")
    [run] = sarif["runs"]
    results = run["results"]
    assert len(results) == 2  # the two SQL findings agree, so they are one issue
    sql = results[0]
    assert sql["ruleId"] == "CWE-89" and sql["level"] == "error"
    region = sql["locations"][0]["physicalLocation"]
    assert region["artifactLocation"]["uri"] == "app.py" and region["region"]["startLine"] == 10
    assert set(sql["properties"]["tools"]) == {"bandit", "semgrep"} and sql["properties"]["suggestedFix"]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert rules["CWE-89"]["helpUri"].endswith("/89.html")
    assert rules["CWE-89"]["properties"]["security-severity"] == "8.0"
    assert results[1]["level"] == "note"
    # every result points at a rule that exists, and the skipped tool is recorded, not hidden
    assert all(r["ruleId"] in rules for r in results)
    notes = run["invocations"][0]["toolExecutionNotifications"]
    assert notes[0]["descriptor"]["id"] == "pip-audit" and "offline" in notes[0]["message"]["text"]
    json.dumps(sarif)  # plain JSON all the way down


def test_html_report_escapes_what_it_shows_and_lists_engines():
    evil = "<script>alert(1)</script>"
    html = to_html(result_with([finding("bandit", "B608", "CWE-89", 4, message=evil)]), source="my <app>")
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert "my &lt;app&gt;" in html
    assert "pip-audit" in html and "skipped" in html
    assert "<script" not in html.lower()  # the report itself has no scripts


def test_an_empty_scan_still_makes_valid_reports():
    empty = result_with([])
    assert to_sarif(empty)["runs"][0]["results"] == []
    assert "No issues reported" in to_html(empty)
    assert json.loads(to_json(empty))["findings"] == []


def test_scan_command_writes_sarif_and_html(tmp_path):
    sarif, html = tmp_path / "r.sarif", tmp_path / "r.html"
    outcome = CliRunner().invoke(
        app, ["scan", str(FIXTURES / "vuln_flask_app"), "--offline", "--sarif", str(sarif), "--html", str(html)]
    )
    assert outcome.exit_code in (0, 1), outcome.output
    data = json.loads(sarif.read_text())
    assert data["runs"][0]["results"] and "SecureCodeAI" in html.read_text()
