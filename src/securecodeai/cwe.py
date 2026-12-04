"""CWE vocabulary: normalising ids, human names, and families.

Different tools report CWEs in different shapes (89, "CWE-89",
"CWE-89: Improper Neutralization of ...", {"id": 89}). `normalize_cwe` turns all
of them into "CWE-89" so findings from different tools can be compared.

The catalog only covers the weaknesses this project targets plus the ones our
scanners commonly emit. Unknown CWEs still work; they just get family "other".
"""

from __future__ import annotations

import re
from typing import Any

# id -> (short name, family)
CWE_CATALOG: dict[int, tuple[str, str]] = {
    # Injection
    20: ("Improper Input Validation", "input-validation"),
    77: ("Command Injection", "injection"),
    78: ("OS Command Injection", "injection"),
    79: ("Cross-site Scripting (XSS)", "injection"),
    89: ("SQL Injection", "injection"),
    94: ("Code Injection", "injection"),
    95: ("Eval Injection", "injection"),
    611: ("XML External Entity (XXE)", "injection"),
    1336: ("Server-Side Template Injection", "injection"),
    117: ("Log Injection", "injection"),
    434: ("Unrestricted Dangerous File Upload", "injection"),
    # Access control
    22: ("Path Traversal", "access-control"),
    284: ("Improper Access Control", "access-control"),
    601: ("Open Redirect", "access-control"),
    639: ("Insecure Direct Object Reference (IDOR)", "access-control"),
    732: ("Incorrect Permission Assignment", "access-control"),
    862: ("Missing Authorization", "access-control"),
    918: ("Server-Side Request Forgery (SSRF)", "access-control"),
    # Secrets and authentication
    259: ("Hard-coded Password", "secrets"),
    287: ("Improper Authentication", "authentication"),
    321: ("Hard-coded Cryptographic Key", "secrets"),
    798: ("Hard-coded Credentials", "secrets"),
    # Cryptography
    295: ("Improper Certificate Validation", "crypto"),
    327: ("Broken or Risky Cryptographic Algorithm", "crypto"),
    328: ("Weak Hash", "crypto"),
    330: ("Insufficiently Random Values", "crypto"),
    347: ("Improper Verification of Cryptographic Signature", "crypto"),
    916: ("Weak Password Hashing", "crypto"),
    522: ("Insufficiently Protected Credentials", "crypto"),
    # Integrity / deserialisation
    502: ("Deserialization of Untrusted Data", "deserialization"),
    # Misconfiguration and robustness
    377: ("Insecure Temporary File", "misconfiguration"),
    400: ("Uncontrolled Resource Consumption", "robustness"),
    489: ("Active Debug Code", "misconfiguration"),
    605: ("Binding to All Network Interfaces", "misconfiguration"),
    703: ("Improper Exception Handling", "robustness"),
    # Broad "category" CWEs (see GENERIC_CWES)
    74: ("Injection (general)", "injection"),
    664: ("Improper Control of a Resource", "other"),
    693: ("Protection Mechanism Failure", "other"),
    707: ("Improper Neutralization", "injection"),
    710: ("Coding Standard Violation", "other"),
    # Common in LLM reviews
    11: ("ASP.NET Debug Binary", "misconfiguration"),
    23: ("Relative Path Traversal", "access-control"),
    36: ("Absolute Path Traversal", "access-control"),
    73: ("External Control of File Name or Path", "access-control"),
    80: ("Basic XSS", "injection"),
    88: ("Argument Injection", "injection"),
    200: ("Exposure of Sensitive Information", "information-disclosure"),
    209: ("Error Message Information Leak", "information-disclosure"),
    215: ("Debug Information Exposure", "misconfiguration"),
    285: ("Improper Authorization", "access-control"),
    306: ("Missing Authentication", "access-control"),
    307: ("No Limit on Login Attempts", "authentication"),
    345: ("Insufficient Verification of Data Authenticity", "crypto"),
    352: ("Cross-Site Request Forgery (CSRF)", "access-control"),
    532: ("Sensitive Information in Log File", "information-disclosure"),
    547: ("Hard-coded Security Constant", "secrets"),
    564: ("SQL Injection via ORM", "injection"),
    759: ("Password Hash Without Salt", "crypto"),
    760: ("Password Hash With Predictable Salt", "crypto"),
    863: ("Incorrect Authorization", "access-control"),
    943: ("Data Query Injection", "injection"),
    1327: ("Binding to an Unrestricted IP Address", "misconfiguration"),
    # Supply chain
    1104: ("Use of Unmaintained Third-Party Component", "supply-chain"),
    1357: ("Reliance on Untrustworthy Component", "supply-chain"),
    1395: ("Dependency on Vulnerable Third-Party Component", "supply-chain"),
}

# CWEs that describe the same underlying problem at different levels of detail.
# Two findings whose CWEs fall in the same cluster are treated as "related"
# when grouping (e.g. Bandit says CWE-259 and Semgrep says CWE-798 for the same
# hard-coded secret). Any CWE not listed is its own cluster.
_CLUSTERS: list[set[int]] = [
    {77, 78, 88},
    {94, 95, 1336},
    {259, 321, 547, 798},
    {327, 328, 759, 760, 916},
    {79, 80},
    {89, 564, 943},
    {22, 23, 36, 73},
    # Access control: an IDOR may be labelled 639 (user-controlled key), 862
    # (missing authorization) or 306 (no authentication at all on the route).
    {284, 285, 306, 639, 862, 863},
    {345, 347},
    {11, 215, 489},
    {605, 1327},
]
_CLUSTER_OF: dict[int, int] = {cwe: min(group) for group in _CLUSTERS for cwe in group}

# Very broad "category" CWEs. An LLM sometimes labels a specific bug with one of
# these (e.g. CWE-20 "Improper Input Validation" for an unsafe yaml.load), so a
# finding with a generic CWE may merge with any issue reported on the same line.
GENERIC_CWES = frozenset({20, 74, 664, 693, 707, 710})

_CWE_RE = re.compile(r"(?:CWE[-_ ]?)?(\d{1,5})", re.IGNORECASE)


def normalize_cwe(value: Any) -> str | None:
    """Return "CWE-<n>" for any common CWE representation, else None."""
    if value is None:
        return None
    if isinstance(value, dict):
        return normalize_cwe(value.get("id"))
    if isinstance(value, (list, tuple)):
        for item in value:
            normalized = normalize_cwe(item)
            if normalized:
                return normalized
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    match = _CWE_RE.search(str(value))
    if not match:
        return None
    number = int(match.group(1))
    return f"CWE-{number}" if number > 0 else None


def cwe_number(cwe: str | None) -> int | None:
    if not cwe:
        return None
    match = _CWE_RE.search(cwe)
    return int(match.group(1)) if match else None


def cwe_name(cwe: str | None) -> str | None:
    number = cwe_number(cwe)
    if number is None:
        return None
    entry = CWE_CATALOG.get(number)
    return entry[0] if entry else None


def cwe_family(cwe: str | None) -> str:
    number = cwe_number(cwe)
    if number is None:
        return "other"
    entry = CWE_CATALOG.get(number)
    return entry[1] if entry else "other"


def is_generic_cwe(cwe: str | None) -> bool:
    return cwe_number(cwe) in GENERIC_CWES


def cwe_cluster(cwe: str | None) -> int | None:
    """Key used to decide whether two CWEs describe the same issue."""
    number = cwe_number(cwe)
    if number is None:
        return None
    return _CLUSTER_OF.get(number, number)
