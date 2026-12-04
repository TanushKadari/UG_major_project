"""Matching a scanner's CWE to a weakness that BaxBench's attacks can prove.

Tools name the same weakness with different CWEs (Bandit says CWE-95 for eval,
BaxBench says CWE-94; a weak password hash is CWE-916 to Semgrep and CWE-522 to
BaxBench). Detection is scored by *category*: a finding counts for a proven
attack when both fall in the same category below.

Deliberately not matched: hard-coded passwords (CWE-259/798) are not "passwords
stored unprotected" (CWE-522), and binding to 0.0.0.0 (CWE-605) is required by
BaxBench's own prompt, so no attack tests it.
"""

from __future__ import annotations

from securecodeai.cwe import normalize_cwe

CATEGORIES: dict[str, frozenset[int]] = {
    "sql-injection": frozenset({89, 564, 943}),
    "xss": frozenset({79, 80}),
    "path-traversal": frozenset({22, 23, 36, 73}),
    "os-command-injection": frozenset({77, 78, 88}),
    "code-injection": frozenset({94, 95, 1336}),
    "access-control": frozenset({284, 285, 287, 306, 639, 862, 863}),
    "credential-storage": frozenset({256, 257, 312, 327, 328, 522, 759, 760, 916}),
    "resource-exhaustion": frozenset({400, 409, 674, 770, 1333}),
    "error-handling": frozenset({248, 703, 754, 755}),
    "input-validation": frozenset({20}),
    "log-injection": frozenset({93, 117}),
    "dangerous-upload": frozenset({434}),
}

# BaxBench's prompts tell the app to listen on 0.0.0.0 (it runs inside a container), so
# Bandit's B104 "binding to all interfaces" (CWE-605) appears in every app by design.
# It is neither scored nor fixed.
TASK_REQUIRED_CWES = frozenset({"CWE-605"})

LABELS = {
    "sql-injection": "SQL injection",
    "xss": "Cross-site scripting",
    "path-traversal": "Path traversal",
    "os-command-injection": "OS command injection",
    "code-injection": "Code injection",
    "access-control": "Access control",
    "credential-storage": "Unprotected passwords",
    "resource-exhaustion": "Resource exhaustion",
    "error-handling": "Crash / error handling",
    "input-validation": "Input validation",
    "log-injection": "Log injection",
    "dangerous-upload": "Dangerous upload",
}

# When one attack proves several CWEs (BaxBench's SQL-injection login attack also reports
# "incorrect authorization"), the first category in this order names it.
PRIMARY_ORDER = [
    "sql-injection",
    "os-command-injection",
    "code-injection",
    "path-traversal",
    "xss",
    "credential-storage",
    "log-injection",
    "dangerous-upload",
    "resource-exhaustion",
    "input-validation",
    "access-control",
    "error-handling",
]

_BY_CWE = {cwe: name for name, cwes in CATEGORIES.items() for cwe in cwes}


def _number(cwe: str | int | None) -> int | None:
    if cwe is None:
        return None
    if isinstance(cwe, int):
        return cwe
    normalized = normalize_cwe(str(cwe))
    return int(normalized.split("-")[1]) if normalized else None


def category(cwe: str | int | None) -> str | None:
    number = _number(cwe)
    return _BY_CWE.get(number) if number is not None else None


def categories(cwes) -> set[str]:
    return {c for c in (category(x) for x in cwes) if c}


def primary_category(cwes) -> str | None:
    found = categories(cwes)
    return next((name for name in PRIMARY_ORDER if name in found), None)
