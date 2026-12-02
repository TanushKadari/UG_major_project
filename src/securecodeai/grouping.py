"""Group findings from different tools that describe the same issue.

Phase 1 rule (deliberately simple and explainable):
  * code findings join a group if they are in the same file, within
    `line_window` lines (or overlapping ranges), and their CWEs are in the same
    cluster (see cwe.py). Findings without a CWE only merge with exact duplicates.
  * dependency findings join a group if they concern the same package in the
    same manifest.

Phase 2 replaces this with a correlation engine that also uses the LLM's
judgement and outputs a calibrated confidence.
"""

from __future__ import annotations

import hashlib

from packaging.utils import canonicalize_name

from securecodeai.cwe import cwe_cluster, cwe_family, cwe_name
from securecodeai.models import Finding, FindingGroup, FindingKind, Location


class _GroupBuilder:
    def __init__(self, first: Finding) -> None:
        self.members: list[Finding] = [first]

    @property
    def lead(self) -> Finding:
        """The most severe member; its CWE and title represent the group."""
        return max(self.members, key=lambda f: (f.severity.rank, f.cwe is not None))

    def matches(self, finding: Finding, line_window: int) -> bool:
        first = self.members[0]
        if finding.kind != first.kind or finding.location.file != first.location.file:
            return False

        if finding.kind == FindingKind.DEPENDENCY:
            a = finding.dependency.package if finding.dependency else ""
            b = first.dependency.package if first.dependency else ""
            return canonicalize_name(a) == canonicalize_name(b)

        if not _lines_close(self.members, finding, line_window):
            return False
        new_cluster = cwe_cluster(finding.cwe)
        if new_cluster is None:
            return any(m.tool == finding.tool and m.rule_id == finding.rule_id for m in self.members)
        return any(cwe_cluster(m.cwe) == new_cluster for m in self.members)

    def build(self) -> FindingGroup:
        lead = self.lead
        starts = [m.location.start_line for m in self.members if m.location.start_line]
        ends = [m.location.end_line or m.location.start_line for m in self.members if m.location.start_line]
        location = Location(
            file=lead.location.file,
            start_line=min(starts) if starts else None,
            end_line=max(e for e in ends if e) if ends else None,
        )
        # Code issues are named by weakness ("SQL Injection"); dependency issues keep
        # their specific title ("flask 0.12.2 has 4 known vulnerabilities").
        is_dependency = lead.kind == FindingKind.DEPENDENCY
        title = lead.title if is_dependency else (cwe_name(lead.cwe) or lead.title)
        key = f"{location.file}|{location.start_line}|{cwe_cluster(lead.cwe)}|{lead.title}"
        return FindingGroup(
            group_id=hashlib.sha1(key.encode()).hexdigest()[:10],
            title=title,
            kind=lead.kind,
            cwe=lead.cwe,
            family=cwe_family(lead.cwe),
            severity=lead.severity,
            location=location,
            tools=sorted({m.tool for m in self.members}),
            fingerprints=[m.fingerprint for m in self.members],
        )


LLM_TOOL = "llm-review"
LLM_EXTRA_WINDOW = 2  # LLMs often point a line or two off the exact statement


def _lines_close(members: list[Finding], finding: Finding, window: int) -> bool:
    start = finding.location.start_line
    end = finding.location.end_line or start
    if start is None:
        return any(m.location.start_line is None for m in members)
    for m in members:
        m_start = m.location.start_line
        if m_start is None:
            continue
        m_end = m.location.end_line or m_start
        overlaps = start <= m_end and m_start <= end
        allowed = window + (LLM_EXTRA_WINDOW if LLM_TOOL in (m.tool, finding.tool) else 0)
        if overlaps or abs(start - m_start) <= allowed:
            return True
    return False


def group_findings(findings: list[Finding], line_window: int = 2) -> list[FindingGroup]:
    ordered = sorted(
        findings,
        key=lambda f: (f.location.file, f.location.start_line or 0, -f.severity.rank),
    )
    builders: list[_GroupBuilder] = []
    for finding in ordered:
        for builder in builders:
            if builder.matches(finding, line_window):
                builder.members.append(finding)
                break
        else:
            builders.append(_GroupBuilder(finding))

    groups = [b.build() for b in builders]
    groups.sort(key=lambda g: (-g.severity.rank, g.location.file, g.location.start_line or 0))
    return groups
