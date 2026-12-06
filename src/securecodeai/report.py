"""Human-readable terminal output for a ScanResult."""

from __future__ import annotations

from rich.console import Console, Group
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from securecodeai.models import EvidenceLevel, ScanResult, Severity, ToolStatus

SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}
STATUS_STYLE = {ToolStatus.OK: "green", ToolStatus.FAILED: "bold red", ToolStatus.SKIPPED: "dim"}
EVIDENCE_STYLE = {
    EvidenceLevel.CONFIRMED: "bold green",
    EvidenceLevel.STRONG: "green",
    EvidenceLevel.MODERATE: "white",
    EvidenceLevel.WEAK: "magenta",
    EvidenceLevel.DISPUTED: "dim strike",
}
VERDICT_TEXT = {"true_positive": "real", "false_positive": "false alarm", "uncertain": "uncertain"}


def severity_text(severity: Severity) -> Text:
    return Text(f" {severity.value.upper()} ", style=SEVERITY_STYLE[severity])


def render(result: ScanResult, console: Console, details: bool = False, min_severity: Severity = Severity.LOW) -> None:
    console.print()
    console.print(Text("SecureCodeAI scan", style="bold"), Text(result.target, style="dim"))
    console.print(_tools_table(result))

    groups = [g for g in result.groups if g.severity.rank >= min_severity.rank]
    hidden = len(result.groups) - len(groups)
    if not groups:
        console.print(Panel("No issues at or above the selected severity.", style="green"))
    else:
        console.print(_issues_table(result, groups))

    console.print(_summary(result, hidden))
    if details and groups:
        console.print()
        for index, group in enumerate(groups, start=1):
            console.print(_group_panel(result, group, index))
    elif groups:
        console.print(Text("Run with --details to see explanations and code for each issue.", style="dim"))


def render_evaluation(evaluation, console: Console) -> None:
    """Print how a scan scored against a ground-truth file."""
    console.print()
    table = Table(title="Evaluation against ground truth", title_justify="left", show_edge=False)
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    table.add_row("Expected issues in scope", str(len(evaluation.considered)))
    table.add_row("Detected", str(len(evaluation.matches)))
    table.add_row("Recall", f"{evaluation.recall:.0%}")
    table.add_row("Precision", f"{evaluation.precision:.0%}")
    if evaluation.has_disputed:
        table.add_row("  recall after AI triage", f"{evaluation.recall_after_triage:.0%}")
        table.add_row("  precision after AI triage", f"{evaluation.precision_after_triage:.0%}")
    for tool, recall in evaluation.per_tool_recall.items():
        scope = evaluation.per_tool_scope.get(tool)
        label = f"  recall if only {tool}" + (f" (of {scope})" if scope is not None else "")
        table.add_row(label, f"{recall:.0%}")
    if evaluation.out_of_scope:
        table.add_row("Out of scope (offline / semantic)", str(len(evaluation.out_of_scope)))
    console.print(table)
    if evaluation.missed:
        console.print(Text("Missed:", style="bold"))
        for item in evaluation.missed:
            note = f" - {item.note}" if item.note else ""
            console.print(f"  {item.id} ({item.cwe}, {item.file}:{item.line}){note}", style="yellow")
    if evaluation.unexpected:
        console.print(Text("Reported but not in ground truth:", style="bold"))
        for group in evaluation.unexpected:
            console.print(f"  {group.title} ({group.cwe}, {group.location}) by {', '.join(group.tools)}", style="dim")


def _tools_table(result: ScanResult) -> Table:
    table = Table(title="Tools", title_justify="left", show_edge=False, pad_edge=False)
    table.add_column("Tool")
    table.add_column("Status")
    table.add_column("Version", style="dim")
    table.add_column("Findings", justify="right")
    table.add_column("Time", justify="right", style="dim")
    table.add_column("Notes", style="dim", overflow="fold")
    for run in result.tools:
        table.add_row(
            run.name,
            Text(run.status.value, style=STATUS_STYLE[run.status]),
            run.version or "",
            str(run.findings) if run.status == ToolStatus.OK else "",
            f"{run.duration_s:.1f}s",
            run.message or "",
        )
    return table


def _issues_table(result: ScanResult, groups) -> Table:
    table = Table(title="Issues", title_justify="left", show_lines=False)
    table.add_column("#", justify="right", style="dim")
    table.add_column("Severity")
    table.add_column("Issue", overflow="fold")
    table.add_column("Evidence")
    table.add_column("CWE", style="dim")
    table.add_column("Location", overflow="fold")
    table.add_column("Found by", overflow="fold")
    for index, group in enumerate(groups, start=1):
        tools = ", ".join(group.tools)
        if len(group.tools) > 1:
            tools = f"[bold]{tools}[/bold]"
        evidence = Text(group.evidence.value, style=EVIDENCE_STYLE[group.evidence]) if group.evidence else Text("")
        table.add_row(
            str(index),
            severity_text(group.severity),
            group.title,
            evidence,
            group.cwe or "",
            str(group.location),
            tools,
        )
    return table


def _summary(result: ScanResult, hidden: int) -> Text:
    counts = result.issue_counts
    parts = [f"{counts[s.value]} {s.value}" for s in Severity if counts[s.value]]
    agreed = sum(1 for g in result.groups if len(g.tools) > 1)
    text = Text()
    text.append(f"{len(result.groups)} issues", style="bold")
    if parts:
        text.append(f" ({', '.join(parts)})")
    text.append(f" from {len(result.findings)} raw findings in {result.duration_s:.1f}s. ")
    text.append(f"{agreed} issue(s) flagged by more than one tool.")
    if hidden:
        text.append(f" {hidden} lower-severity issue(s) hidden.", style="dim")
    levels = [g.evidence for g in result.groups if g.evidence]
    if levels:
        parts = [f"{levels.count(level)} {level.value}" for level in EvidenceLevel if levels.count(level)]
        text.append("\nEvidence: " + ", ".join(parts) + ".")
    if result.llm:
        usage = result.llm
        model = usage.model_version or usage.model
        if usage.models:  # SCAI_LLM_MODEL=auto: say which models answered
            model = "auto (" + ", ".join(f"{name} \u00d7{count}" for name, count in usage.models.items()) + ")"
        text.append(
            f"\nAI: {usage.provider} {model}: {usage.requests} request(s), "
            f"{usage.prompt_tokens + usage.output_tokens:,} tokens, {usage.cache_hits} answer(s) reused from cache.",
            style="dim",
        )
        if usage.dropped_findings:
            text.append(
                f" {usage.dropped_findings} AI finding(s) dropped: they pointed at code that doesn't exist.",
                style="dim",
            )
    return text


def _group_panel(result: ScanResult, group, index: int) -> Panel:
    parts = []
    for finding in result.findings_for(group):
        header = Text()
        header.append(f"{finding.tool}", style="bold")
        header.append(f" [{finding.rule_id}] ", style="dim")
        header.append(finding.title)
        parts.append(header)
        parts.append(Text(finding.message))
        if finding.fix:
            parts.append(Text(f"Fix: {finding.fix}", style="green"))
        if finding.dependency and finding.dependency.fixed_version:
            dep = finding.dependency
            parts.append(Text(f"Fix: upgrade {dep.package} to >= {dep.fixed_version}", style="green"))
        parts.append(Text(""))
    if group.llm_verdict:
        verdict = VERDICT_TEXT.get(group.llm_verdict, group.llm_verdict)
        confidence = f" ({group.llm_verdict_confidence:.0%} sure)" if group.llm_verdict_confidence is not None else ""
        parts.append(Text(f"AI check: {verdict}{confidence}. {group.llm_reason or ''}", style="italic"))
        parts.append(Text(""))
    lead_snippet = next((f.snippet for f in result.findings_for(group) if f.snippet), None)
    if lead_snippet:
        lexer = "text" if group.location.file.endswith(".txt") else "python"
        parts.append(
            Syntax(
                lead_snippet,
                lexer,
                line_numbers=bool(group.location.start_line),
                start_line=group.location.start_line or 1,
                word_wrap=True,
            )
        )
    title = Text()
    title.append(f"{index}. ")
    title.append_text(severity_text(group.severity))
    title.append(f" {group.title}  ")
    title.append(str(group.location), style="dim")
    if group.evidence:
        title.append(f"  [{group.evidence.value}]", style=EVIDENCE_STYLE[group.evidence])
    return Panel(Group(*parts), title=title, title_align="left")
