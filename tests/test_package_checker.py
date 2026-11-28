from datetime import datetime, timedelta, timezone

import pytest

from securecodeai.models import Severity
from securecodeai.scanners.package_checker import PackageChecker, PackageInfo, closest_popular, edit_distance


class FakePyPI:
    """Stands in for PyPIClient so these tests run offline and deterministically."""

    def __init__(self, packages: dict[str, PackageInfo]):
        self.packages = packages

    def lookup(self, name: str) -> PackageInfo:
        return self.packages.get(name.lower(), PackageInfo(exists=False, versions=set(), first_release=None))


def _info(days_old: int, versions=("1.0.0",)) -> PackageInfo:
    return PackageInfo(
        exists=True,
        versions=set(versions),
        first_release=datetime.now(timezone.utc) - timedelta(days=days_old),
    )


def _scan(tmp_path, requirements: str, packages: dict[str, PackageInfo]):
    (tmp_path / "requirements.txt").write_text(requirements)
    checker = PackageChecker(client=FakePyPI(packages))
    return checker.scan(tmp_path)


def test_edit_distance():
    assert edit_distance("requests", "requests") == 0
    assert edit_distance("reqeusts", "requests") == 1  # adjacent swap counts once
    assert edit_distance("flask", "flasks") == 1
    assert edit_distance("djanga", "django") == 1
    assert edit_distance("abc", "xyz") == 3


@pytest.mark.parametrize(
    "name, expected",
    [("reqeusts", "requests"), ("numpyy", "numpy"), ("requests", None), ("flask", None), ("abc", None)],
)
def test_closest_popular(name, expected):
    assert closest_popular(name) == expected


def test_nonexistent_package_is_high(tmp_path):
    findings = _scan(tmp_path, "flask-secure-auth-utils==1.0\n", {})
    assert len(findings) == 1
    assert findings[0].rule_id == "package-not-found"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cwe == "CWE-1357"


def test_nonexistent_typo_suggests_real_name(tmp_path):
    findings = _scan(tmp_path, "reqeusts\n", {})
    assert "Did you mean 'requests'" in findings[0].message


@pytest.mark.parametrize("days_old, severity", [(10, Severity.HIGH), (400, Severity.MEDIUM), (3000, Severity.LOW)])
def test_typosquat_severity_depends_on_age(tmp_path, days_old, severity):
    findings = _scan(tmp_path, "reqeusts==1.0.0\n", {"reqeusts": _info(days_old)})
    assert [f.rule_id for f in findings] == ["possible-typosquat"]
    assert findings[0].severity == severity


def test_brand_new_package_is_low(tmp_path):
    findings = _scan(tmp_path, "shiny-new-lib==1.0.0\n", {"shiny-new-lib": _info(5)})
    assert [f.rule_id for f in findings] == ["very-new-package"]
    assert findings[0].severity == Severity.LOW


def test_hallucinated_version(tmp_path):
    findings = _scan(tmp_path, "flask==9.9.9\n", {"flask": _info(5000, versions=("2.0.0", "3.0.0"))})
    assert [f.rule_id for f in findings] == ["version-not-found"]


def test_established_package_is_clean(tmp_path):
    assert _scan(tmp_path, "flask==3.0.0\n", {"flask": _info(5000, versions=("3.0.0",))}) == []
