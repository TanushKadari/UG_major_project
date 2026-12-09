"""Scan reports as files you can keep or hand on.

* JSON: the full scan result, exactly what `securecodeai scan --json` writes.
* SARIF 2.1.0: the standard format for static-analysis results. GitHub code scanning, VS Code's
  SARIF viewer and most CI tools read it. One result per issue (findings that several tools agree
  on are one issue), each with the tools that found it and its evidence level.
* HTML: one self-contained page (no scripts, no outside files) to open in a browser, print or
  attach to a report.

Used by `securecodeai scan --sarif/--html` and by the demo page's download buttons.
"""

from __future__ import annotations

import html
from collections import Counter

from securecodeai import __version__
from securecodeai.models import FindingGroup, ScanResult, Severity, ToolStatus

PROJECT_URL = "https://github.com/TanushKadari/UG_major_project"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
# GitHub sorts code-scanning alerts by a 0-10 "security-severity". This is our severity written as
# that number (the middle of GitHub's band for each level). It is not a CVSS score.
SECURITY_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "1.0"}
SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

EVIDENCE_TEXT = {
    "confirmed": "a database fact (a known CVE or a package that doesn't exist)",
    "strong": "two independent sources agree",
    "moderate": "one scanner, not contradicted",
    "weak": "only the AI reviewer reports it",
    "disputed": "a scanner reported it; AI triage called it a likely false alarm",
}


def _sev(group: FindingGroup) -> str:
    return group.severity.value


def _ordered(result: ScanResult) -> list[FindingGroup]:
    return sorted(
        result.groups,
        key=lambda g: (-g.severity.rank, g.location.file, g.location.start_line or 0),
    )


def _rule_id(group: FindingGroup) -> str:
    return group.cwe or f"SCAI-{group.family}"


def _cwe_number(cwe: str | None) -> str | None:
    if cwe and cwe.upper().startswith("CWE-") and cwe[4:].isdigit():
        return cwe[4:]
    return None


def to_json(result: ScanResult) -> str:
    return result.model_dump_json(indent=2)


def to_sarif(result: ScanResult) -> dict:
    rules: dict[str, dict] = {}
    results: list[dict] = []
    for group in _ordered(result):
        findings = result.findings_for(group)
        lead = findings[0] if findings else None
        rule_id = _rule_id(group)
        name = (lead.cwe_name if lead else None) or group.title
        rule = rules.get(rule_id)
        if rule is None:
            rule = {
                "id": rule_id,
                "name": "".join(part.capitalize() for part in str(name).replace("-", " ").split()) or rule_id,
                "shortDescription": {"text": name},
                "fullDescription": {"text": group.title},
                "defaultConfiguration": {"level": SARIF_LEVEL[_sev(group)]},
                "properties": {
                    "tags": ["security"] + ([group.cwe] if group.cwe else []),
                    "security-severity": SECURITY_SEVERITY[_sev(group)],
                },
            }
            number = _cwe_number(group.cwe)
            if number:
                rule["helpUri"] = f"https://cwe.mitre.org/data/definitions/{number}.html"
            rules[rule_id] = rule
        elif float(SECURITY_SEVERITY[_sev(group)]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"] = SECURITY_SEVERITY[_sev(group)]
            rule["defaultConfiguration"]["level"] = SARIF_LEVEL[_sev(group)]

        location: dict = {"artifactLocation": {"uri": group.location.file, "uriBaseId": "%SRCROOT%"}}
        if group.location.start_line:
            location["region"] = {
                "startLine": group.location.start_line,
                "endLine": max(group.location.start_line, group.location.end_line or group.location.start_line),
            }
        message = lead.message if lead else group.title
        fixes = [f.fix for f in findings if f.fix]
        properties = {
            "severity": _sev(group),
            "tools": group.tools,
            "evidence": group.evidence.value if group.evidence else None,
            "rules": sorted({f"{f.tool}:{f.rule_id}" for f in findings}),
        }
        if group.llm_verdict:
            properties["aiTriage"] = {
                "verdict": group.llm_verdict,
                "confidence": group.llm_verdict_confidence,
                "reason": group.llm_reason,
            }
        if fixes:
            properties["suggestedFix"] = fixes[0]
        results.append(
            {
                "ruleId": rule_id,
                "level": SARIF_LEVEL[_sev(group)],
                "message": {"text": f"{group.title}: {message}" if message and message != group.title else group.title},
                "locations": [{"physicalLocation": location}],
                "partialFingerprints": {"securecodeaiIssue/v1": group.group_id},
                "properties": properties,
            }
        )

    notifications = [
        {
            "level": "error" if run.status == ToolStatus.FAILED else "note",
            "message": {"text": f"{run.name} {run.status.value}" + (f": {run.message}" if run.message else "")},
            "descriptor": {"id": run.name},
        }
        for run in result.tools
        if run.status != ToolStatus.OK
    ]
    invocation = {
        "executionSuccessful": any(run.status == ToolStatus.OK for run in result.tools),
        "startTimeUtc": result.started_at.isoformat().replace("+00:00", "Z"),
    }
    if notifications:
        invocation["toolExecutionNotifications"] = notifications
    run = {
        "tool": {
            "driver": {
                "name": "SecureCodeAI",
                "version": __version__,
                "informationUri": PROJECT_URL,
                "rules": list(rules.values()),
            },
            "extensions": [
                {"name": t.name, **({"version": t.version} if t.version else {})}
                for t in result.tools
                if t.status == ToolStatus.OK
            ],
        },
        "invocations": [invocation],
        "results": results,
    }
    if result.llm:
        run["properties"] = {
            "ai": {
                "provider": result.llm.provider,
                "model": result.llm.model,
                "requests": result.llm.requests,
                "models": dict(result.llm.models or {}),
            }
        }
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [run]}


_CSS = """
body{font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif;color:#141b47;margin:0;background:#f2f4fa}
main{max-width:1040px;margin:0 auto;padding:36px 28px 56px}
h1{font-size:28px;margin:0}h2{font-size:19px;margin:36px 0 10px}
.sub{color:#4a5282;margin-top:6px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-top:24px}
.tile{background:#fff;border:1px solid #d3d8ea;border-radius:10px;padding:12px 14px}
.tile b{display:block;font-size:26px;line-height:1.1}.tile span{font-size:13px;color:#4a5282}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #d3d8ea;border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-top:1px solid #e6e9f4;vertical-align:top;font-size:14px}
th{font-size:12.5px;color:#4a5282;border-top:0;background:#f8f9fd}
.sev{display:inline-block;min-width:64px;text-align:center;padding:2px 8px;border-radius:6px;
  font-size:12px;font-weight:700}
.critical{background:#c4203f;color:#fff}.high{background:#fde7eb;color:#c4203f}
.medium{background:#fff3dc;color:#9a5b00}.low,.info{background:#e6e9f4;color:#4a5282}
.ok{color:#0a7d5f;font-weight:700}.skipped{color:#9a5b00;font-weight:700}.failed{color:#c4203f;font-weight:700}
.detail{color:#4a5282;font-size:13.5px}.detail p{margin:4px 0}
code{font:12.5px ui-monospace,Menlo,monospace}
.note{margin-top:28px;padding:12px 14px;border-radius:10px;background:#fff3dc;color:#9a5b00;font-size:14px}
footer{margin-top:28px;font-size:13px;color:#4a5282}
@media print{body{background:#fff}main{padding:0}}
"""


def to_html(result: ScanResult, title: str = "SecureCodeAI scan report", source: str | None = None) -> str:
    e = html.escape
    groups = _ordered(result)
    counts = Counter(_sev(g) for g in groups)
    when = result.started_at.strftime("%d %b %Y, %H:%M UTC")
    tiles = [f'<div class="tile"><b>{len(groups)}</b><span>issues</span></div>']
    tiles += [
        f'<div class="tile"><b>{counts.get(level, 0)}</b><span>{level}</span></div>'
        for level in SEVERITY_ORDER
        if counts.get(level) or level in ("critical", "high", "medium")
    ]
    engine_rows = "".join(
        f'<tr><td>{e(t.name)}</td><td class="{e(t.status.value)}">{e(t.status.value)}</td>'
        f"<td>{e(t.version or '')}</td><td>{t.duration_s:.1f} s</td><td>{t.findings}</td>"
        f'<td class="detail">{e(t.message or "")}</td></tr>'
        for t in result.tools
    )
    issue_rows = []
    for group in groups:
        findings = result.findings_for(group)
        lead = findings[0] if findings else None
        cwe = " ".join(x for x in (group.cwe, lead.cwe_name if lead else None) if x)
        messages = "".join(f"<p>{e(m)}</p>" for m in dict.fromkeys(f.message for f in findings))
        fix = next((f.fix for f in findings if f.fix), None)
        evidence = group.evidence.value if group.evidence else ""
        why = f"<p><b>Evidence: {e(evidence)}</b>, {e(EVIDENCE_TEXT.get(evidence, ''))}.</p>" if evidence else ""
        triage = (
            f"<p>AI triage: {e(group.llm_verdict.replace('_', ' '))}"
            + (f" ({round(group.llm_verdict_confidence * 100)}%)" if group.llm_verdict_confidence is not None else "")
            + (f". {e(group.llm_reason)}" if group.llm_reason else "")
            + "</p>"
            if group.llm_verdict
            else ""
        )
        issue_rows.append(
            f'<tr><td><span class="sev {e(_sev(group))}">{e(_sev(group))}</span></td>'
            f'<td><b>{e(group.title)}</b><div class="detail">{messages}'
            + (f"<p><b>Suggested:</b> {e(fix)}</p>" if fix else "")
            + f"{why}{triage}</div></td>"
            f"<td>{e(cwe)}</td><td><code>{e(str(group.location))}</code></td>"
            f"<td>{e(', '.join(group.tools))}</td></tr>"
        )
    issues = (
        "<table><thead><tr><th>Severity</th><th>Issue</th><th>Weakness</th><th>Where</th><th>Found by</th>"
        f"</tr></thead><tbody>{''.join(issue_rows)}</tbody></table>"
        if issue_rows
        else "<p>No issues reported.</p>"
    )
    ai = ""
    if result.llm:
        models = ", ".join(f"{m} ×{n}" for m, n in (result.llm.models or {}).items()) or result.llm.model
        ai = f'<p class="sub">AI: {e(result.llm.provider)} ({e(models)}), {result.llm.requests} requests.</p>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{e(title)}</title><style>{_CSS}</style></head>
<body><main>
<h1>{e(title)}</h1>
<p class="sub">{e(source or result.target)}, scanned {e(when)} in {result.duration_s:.1f} s
by SecureCodeAI {e(__version__)}.</p>
{ai}
<div class="tiles">{"".join(tiles)}</div>
<h2>Issues, worst first</h2>
{issues}
<h2>Engines</h2>
<table><thead><tr><th>Engine</th><th>Status</th><th>Version</th><th>Time</th><th>Findings</th><th>Note</th></tr></thead>
<tbody>{engine_rows}</tbody></table>
<p class="note">A short list isn't proof of safety. On the BaxBench apps, Bandit and Semgrep missed every
weakness that real attacks proved, and the AI reviewer found fewer than half. Skipped engines checked nothing.</p>
<footer>SecureCodeAI {e(__version__)}. {e(PROJECT_URL)}</footer>
</main></body></html>
"""


def severity_counts(result: ScanResult) -> dict[str, int]:
    counts = Counter(g.severity.value for g in result.groups)
    return {level.value: counts.get(level.value, 0) for level in Severity}
