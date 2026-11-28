import pytest

from securecodeai.cwe import cwe_cluster, cwe_family, cwe_name, normalize_cwe


@pytest.mark.parametrize(
    "raw, expected",
    [
        (89, "CWE-89"),
        ("89", "CWE-89"),
        ("CWE-89", "CWE-89"),
        ("cwe_89", "CWE-89"),
        ("CWE-89: Improper Neutralization of Special Elements", "CWE-89"),
        ({"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"}, "CWE-78"),
        (["CWE-22: Path Traversal", "CWE-23"], "CWE-22"),
        (None, None),
        ("", None),
        (0, None),
        ("not a cwe", None),
    ],
)
def test_normalize_cwe(raw, expected):
    assert normalize_cwe(raw) == expected


def test_names_and_families():
    assert cwe_name("CWE-89") == "SQL Injection"
    assert cwe_family("CWE-89") == "injection"
    assert cwe_family("CWE-918") == "access-control"
    assert cwe_family("CWE-99999") == "other"
    assert cwe_name(None) is None


def test_clusters_link_related_cwes():
    assert cwe_cluster("CWE-259") == cwe_cluster("CWE-798")  # hard-coded password vs credentials
    assert cwe_cluster("CWE-327") == cwe_cluster("CWE-916")  # weak algorithm vs weak password hash
    assert cwe_cluster("CWE-89") != cwe_cluster("CWE-79")  # SQLi and XSS are different issues
