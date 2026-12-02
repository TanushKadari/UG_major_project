"""Show a RepairReport in the terminal and save it (report, patches, patched copy) to a folder."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

from rich.console import Console, Group
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich.text import Text

from securecodeai.fixing.edits import changed_files, unified_diff
from securecodeai.fixing.models import ACCEPTED, GateName, GateStatus, IssueRepair, RepairReport, RepairStatus

STATUS_STYLE = {
    RepairStatus.VERIFIED: "bold green",
    RepairStatus.VERIFIED_SCANNER_DISAGREES: "green",
    RepairStatus.VERIFIED_STATIC: "green",
    RepairStatus.UNVERIFIED: "yellow",
    RepairStatus.FIXED_EARLIER: "cyan",
    RepairStatus.REJECTED: "bold red",
    RepairStatus.ERROR: "red",
}
STATUS_TEXT = {
    RepairStatus.VERIFIED: "verified",
    RepairStatus.VERIFIED_SCANNER_DISAGREES: "verified (scanner disagrees)",
    RepairStatus.VERIFIED_STATIC: "verified (scan only)",
    RepairStatus.UNVERIFIED: "unverified",
    RepairStatus.FIXED_EARLIER: "fixed earlier",
    RepairStatus.REJECTED: "not fixed",
    RepairStatus.ERROR: "not fixed",
}
GATE_MARK = {GateStatus.PASSED: ("✓", "green"), GateStatus.FAILED: ("✗", "bold red"), GateStatus.SKIPPED: ("–", "dim")}
GATE_ORDER = [GateName.APPLY, GateName.HONEST, GateName.RESCAN, GateName.EXPLOIT, GateName.REGRESSION]


def render_repair(report: RepairReport, console: Console, details: bool = False) -> None:
    console.print()
    console.print(Text("SecureCodeAI fix", style="bold"), Text(report.target, style="dim"))
    info = f"mode: {report.mode}   sandbox: {report.sandbox}   model: {report.model or 'none'}"
    console.print(Text(info, style="dim"))
    if report.baseline:
        b = report.baseline
        if b.ran:
            console.print(
                Text(
                    f"Before fixing: {len(b.exploits_reproduced)} attacks worked, "
                    f"{b.functional_passed}/{b.functional_total} feature checks passed.",
                    style="dim",
                )
            )
    for note in report.notes:
        console.print(Text(f"! {note}", style="yellow"))

    table = Table(show_edge=False, header_style="bold")
    table.add_column("#", justify="right", style="dim")
    table.add_column("Issue", min_width=20, overflow="fold")
    table.add_column("Where", style="dim", no_wrap=True)
    table.add_column("Result", no_wrap=True)
    table.add_column("Tries", justify="right")
    for gate in GATE_ORDER:
        table.add_column(gate.value, justify="center")
    for index, issue in enumerate(report.issues, start=1):
        final = issue.final
        marks = []
        for gate in GATE_ORDER:
            status = final.gate_status(gate) if final else None
            mark, style = GATE_MARK.get(status, ("", "dim"))
            marks.append(Text(mark, style=style))
        table.add_row(
            str(index),
            issue.expected_id or issue.title,
            f"{issue.file}:{issue.line}" if issue.line else issue.file,
            Text(STATUS_TEXT[issue.status], style=STATUS_STYLE[issue.status]),
            str(len(issue.attempts)),
            *marks,
        )
    console.print(table)
    console.print(
        Text(
            "✓ passed  ✗ failed  – not applicable.  apply: edits apply and compile · honest: no hiding tricks · "
            "rescan: scanners agree · exploit: the real attack is blocked · regression: features still work. "
            "'fixed earlier': an earlier fix in this run already removed it. 'scanner disagrees': the attack is "
            "blocked and nothing broke, but a scanner can't see the fix (use --strict to reject these).",
            style="dim",
        )
    )

    m = report.metrics()
    summary = Text()
    summary.append(f"{m.verified} verified", style="bold green")
    summary.append(f", {m.verified_scanner_disagrees} verified (scanner disagrees)")
    summary.append(f", {m.verified_static} verified by scanners only, {m.fixed_earlier} fixed earlier, ")
    summary.append(f"{m.unverified} unverified", style="yellow")
    summary.append(", ")
    summary.append(f"{m.failed} not fixed", style="bold red" if m.failed else "")
    summary.append(f"  ({m.attempts} attempts, {report.duration_s:.0f}s)")
    console.print(summary)
    if m.claimed_fixed:
        console.print(
            Text(
                f"The AI said 'fixed' {m.claimed_fixed} times; {m.false_fix_claims} of those fixes failed a check. "
                f"Scanners accepted a fix the attack still beat: {m.static_gap}. "
                f"Attack blocked but a scanner still complained: {m.static_over_rejection}.",
                style="dim",
            )
        )
    if details:
        for index, issue in enumerate(report.issues, start=1):
            console.print(_issue_panel(issue, index))


def _issue_panel(issue: IssueRepair, index: int) -> Panel:
    parts: list = []
    if issue.note:
        parts.append(Text(issue.note, style="dim"))
    for attempt in issue.attempts:
        head = Text(f"Attempt {attempt.number}: ", style="bold")
        head.append(attempt.status.value, style=STATUS_STYLE[attempt.status])
        parts.append(head)
        if attempt.explanation:
            parts.append(Text(attempt.explanation))
        if attempt.error:
            parts.append(Text(attempt.error, style="red"))
        for gate in attempt.gates:
            mark, style = GATE_MARK[gate.status]
            line = Text(f"  {mark} {gate.gate.value}: ", style=style)
            line.append(gate.summary, style="default")
            parts.append(line)
            for detail in gate.details[:5]:
                parts.append(Text(f"      {detail}", style="dim"))
        if attempt.diff:
            parts.append(Syntax(attempt.diff, "diff", theme="ansi_dark", word_wrap=True))
    title = f"{index}. {issue.expected_id or issue.title}  ({issue.file}:{issue.line})"
    return Panel(Group(*parts), title=title, title_align="left", border_style=STATUS_STYLE[issue.status])


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:50] or "issue"


def save_outputs(report: RepairReport, workdir: Path, out: Path) -> dict[str, Path]:
    """Write the report, one patch per issue and (cumulative mode) the fully patched copy."""
    out.mkdir(parents=True, exist_ok=True)
    for owned in ("patched", "patches", "review"):
        if (out / owned).exists():
            shutil.rmtree(out / owned)
    written: dict[str, Path] = {}

    report_path = out / "report.json"
    data = report.model_dump(mode="json")
    data["metrics"] = report.metrics().model_dump(mode="json")
    report_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    written["report"] = report_path

    for index, issue in enumerate(report.issues, start=1):
        final = issue.final
        if final is None or not final.diff:
            continue
        if issue.status in ACCEPTED:
            folder = out / "patches"
        elif issue.status == RepairStatus.UNVERIFIED:
            folder = out / "review"
        else:
            continue
        folder.mkdir(exist_ok=True)
        (folder / f"{index:02d}-{_slug(issue.expected_id or issue.title)}.patch").write_text(
            final.diff, encoding="utf-8"
        )
    if (out / "patches").exists():
        written["patches"] = out / "patches"
    if (out / "review").exists():
        written["review"] = out / "review"

    original, current = workdir / "original", workdir / "current"
    if report.mode == "cumulative" and current.exists():
        files = changed_files(original, current)
        if files:
            shutil.copytree(current, out / "patched")
            combined = out / "all-fixes.patch"
            combined.write_text(unified_diff(original, current, files), encoding="utf-8")
            written["patched"] = out / "patched"
            written["combined"] = combined
    return written
