from securecodeai.grouping import group_findings
from securecodeai.models import DependencyInfo, Finding, FindingKind, Location, Severity


def _code(tool, rule, cwe, line, severity=Severity.MEDIUM, file="app.py"):
    return Finding(
        tool=tool,
        rule_id=rule,
        title=rule,
        message="",
        severity=severity,
        cwe=cwe,
        location=Location(file=file, start_line=line, end_line=line),
    )


def test_same_issue_from_two_tools_is_one_group():
    findings = [
        _code("bandit", "B608", "CWE-89", 18, Severity.MEDIUM),
        _code("semgrep", "scai-sqli", "CWE-89", 18, Severity.HIGH),
    ]
    groups = group_findings(findings)
    assert len(groups) == 1
    assert groups[0].tools == ["bandit", "semgrep"]
    assert groups[0].severity == Severity.HIGH  # the most severe member wins
    assert groups[0].title == "SQL Injection"


def test_related_cwes_merge():
    findings = [_code("bandit", "B105", "CWE-259", 10), _code("semgrep", "scai-secret", "CWE-798", 10)]
    assert len(group_findings(findings)) == 1


def test_different_issues_on_nearby_lines_stay_separate():
    findings = [_code("semgrep", "scai-sqli", "CWE-89", 10), _code("semgrep", "scai-xss", "CWE-79", 11)]
    assert len(group_findings(findings)) == 2


def test_far_apart_lines_stay_separate():
    findings = [_code("bandit", "B608", "CWE-89", 10), _code("semgrep", "scai-sqli", "CWE-89", 40)]
    assert len(group_findings(findings)) == 2


def test_different_files_stay_separate():
    findings = [_code("bandit", "B608", "CWE-89", 10, file="a.py"), _code("bandit", "B608", "CWE-89", 10, file="b.py")]
    assert len(group_findings(findings)) == 2


def test_dependency_findings_group_by_package():
    def dep(tool, rule, package, line):
        return Finding(
            tool=tool,
            rule_id=rule,
            kind=FindingKind.DEPENDENCY,
            title=f"{package} issue",
            message="",
            severity=Severity.MEDIUM,
            location=Location(file="requirements.txt", start_line=line, end_line=line),
            dependency=DependencyInfo(package=package),
        )

    findings = [
        dep("pip-audit", "vulnerable-dependency", "PyYAML", 3),
        dep("package-check", "very-new-package", "pyyaml", 3),
        dep("pip-audit", "vulnerable-dependency", "flask", 1),
    ]
    groups = group_findings(findings)
    assert len(groups) == 2


def test_generic_cwe_merges_with_same_line_issue():
    """An AI label like CWE-20 for an unsafe yaml.load is the same issue as Semgrep's CWE-502."""
    findings = [
        _code("semgrep", "scai-yaml", "CWE-502", 30, Severity.CRITICAL),
        _code("llm-review", "llm-cwe-20", "CWE-20", 30, Severity.CRITICAL),
    ]
    groups = group_findings(findings)
    assert len(groups) == 1
    assert groups[0].cwe == "CWE-502"  # the specific label represents the group
    assert groups[0].tools == ["llm-review", "semgrep"]


def test_generic_cwe_does_not_swallow_distant_issues():
    findings = [_code("semgrep", "scai-yaml", "CWE-502", 30), _code("bandit", "B999", "CWE-20", 33)]
    assert len(group_findings(findings)) == 2
