"""Command-line interface: `securecodeai scan <path>`."""

from __future__ import annotations

from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from securecodeai import __version__
from securecodeai.engine import DEFAULT_TOOLS, build_scanners
from securecodeai.engine import scan as run_scan
from securecodeai.groundtruth import GroundTruth, evaluate
from securecodeai.models import Severity, ToolStatus
from securecodeai.report import render, render_evaluation

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="SecureCodeAI: detect, explain, fix and verify vulnerabilities in AI-generated code.",
)
console = Console()


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, resolve_path=True, help="Folder or file to scan."),
    tools: str = typer.Option(",".join(DEFAULT_TOOLS), "--tools", "-t", help="Comma-separated scanners to run."),
    offline: bool = typer.Option(False, "--offline", help="Skip checks that need the internet."),
    json_out: Path | None = typer.Option(None, "--json", "-o", help="Write full results to this JSON file."),
    details: bool = typer.Option(False, "--details", "-d", help="Show explanation and code for each issue."),
    min_severity: Severity = typer.Option(Severity.LOW, "--min-severity", help="Hide issues below this."),
    fail_on: Severity | None = typer.Option(
        None, "--fail-on", help="Exit with code 1 if any issue is at or above this severity (for CI)."
    ),
    semgrep_config: list[str] = typer.Option(
        [], "--semgrep-config", help="Extra Semgrep config, e.g. p/python (needs internet). Repeatable."
    ),
    expected: Path | None = typer.Option(
        None, "--expected", exists=True, help="Ground-truth JSON: also print recall/precision."
    ),
) -> None:
    """Scan a project and report security issues."""
    tool_list = [t.strip() for t in tools.split(",") if t.strip()]
    try:
        with console.status("Scanning...", spinner="dots"):
            result = run_scan(path, tool_list, offline=offline, semgrep_configs=semgrep_config)
    except ValueError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from exc

    render(result, console, details=details, min_severity=min_severity)

    if expected:
        render_evaluation(evaluate(result, GroundTruth.load(expected), min_severity=min_severity), console)

    if json_out:
        json_out.write_text(result.model_dump_json(indent=2), encoding="utf-8")
        console.print(f"JSON report written to {json_out}")

    if all(run.status != ToolStatus.OK for run in result.tools):
        console.print("[red]No scanner ran successfully.[/red]")
        raise typer.Exit(2)
    if fail_on and result.groups_at_or_above(fail_on):
        raise typer.Exit(1)


@app.command("tools")
def list_tools() -> None:
    """Show which scanners are installed."""
    table = Table(show_edge=False)
    table.add_column("Name (--tools)")
    table.add_column("Description")
    table.add_column("Installed")
    table.add_column("Version", style="dim")
    table.add_column("Needs internet")
    for key, scanner in zip(DEFAULT_TOOLS, build_scanners(DEFAULT_TOOLS), strict=True):
        available = scanner.is_available()
        table.add_row(
            key,
            scanner.description,
            "[green]yes[/green]" if available else "[red]no[/red]",
            (scanner.version() or "") if available else "",
            "yes" if scanner.requires_network else "no",
        )
    console.print(table)


@app.command()
def version() -> None:
    """Print the SecureCodeAI version."""
    console.print(__version__)


if __name__ == "__main__":
    app()
