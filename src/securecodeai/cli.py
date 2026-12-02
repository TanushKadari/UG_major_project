"""Command-line interface: `securecodeai scan`, `securecodeai fix`, `securecodeai llm check`, `securecodeai sandbox`."""

from __future__ import annotations

import shutil
import tempfile
from enum import Enum
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from securecodeai import __version__
from securecodeai.engine import DEFAULT_TOOLS, LLMOptions, build_scanners
from securecodeai.engine import scan as run_scan
from securecodeai.fixing.output import render_repair, save_outputs
from securecodeai.fixing.pipeline import Repairer, RepairOptions
from securecodeai.fixing.sandbox import DEFAULT_IMAGE, DockerSandbox, LocalSandbox, Sandbox, build_image
from securecodeai.groundtruth import GroundTruth, evaluate
from securecodeai.llm.client import LLMError
from securecodeai.llm.prompts import PING_SYSTEM, PING_USER
from securecodeai.llm.schemas import PingResponse
from securecodeai.llm.settings import LLMSettings, build_client
from securecodeai.models import ScanResult, Severity, ToolStatus
from securecodeai.report import render, render_evaluation

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="SecureCodeAI: detect, explain, fix and verify vulnerabilities in AI-generated code.",
)
llm_app = typer.Typer(no_args_is_help=True, help="Set up and test the AI reviewer.")
app.add_typer(llm_app, name="llm")
sandbox_app = typer.Typer(no_args_is_help=True, help="Set up the Docker sandbox that runs attacks safely.")
app.add_typer(sandbox_app, name="sandbox")
console = Console()


class LLMMode(str, Enum):
    both = "both"
    detect = "detect"
    triage = "triage"


class SandboxKind(str, Enum):
    docker = "docker"
    local = "local"
    none = "none"


def _llm_options(mode: LLMMode, model: str | None, provider: str | None, no_cache: bool) -> LLMOptions:
    settings = LLMSettings.from_env(model=model, provider=provider)
    if no_cache:
        settings.cache_dir = None
    client, reason = build_client(settings)
    return LLMOptions(
        client=client,
        unavailable=reason,
        detect=mode in (LLMMode.both, LLMMode.detect),
        triage=mode in (LLMMode.both, LLMMode.triage),
        max_chars=settings.max_chars,
    )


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
    llm: bool = typer.Option(False, "--llm", help="Also use the AI reviewer (needs GEMINI_API_KEY in .env)."),
    llm_mode: LLMMode = typer.Option(
        LLMMode.both, "--llm-mode", help="detect: AI finds issues; triage: AI judges scanner issues; both."
    ),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Override SCAI_LLM_MODEL for this run."),
    llm_provider: str | None = typer.Option(None, "--llm-provider", help="gemini or ollama."),
    no_llm_cache: bool = typer.Option(False, "--no-llm-cache", help="Ask the AI again instead of reusing answers."),
) -> None:
    """Scan a project and report security issues."""
    tool_list = [t.strip() for t in tools.split(",") if t.strip()]
    llm_options = _llm_options(llm_mode, llm_model, llm_provider, no_llm_cache) if llm else None
    try:
        with console.status("Scanning..." + (" (the AI review can take a minute)" if llm else ""), spinner="dots"):
            result = run_scan(path, tool_list, offline=offline, semgrep_configs=semgrep_config, llm=llm_options)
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
    """Show which scanners are installed, and whether the AI reviewer is configured."""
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
    settings = LLMSettings.from_env()
    client, reason = build_client(settings)
    table.add_row(
        "llm (--llm)",
        "AI security review and triage",
        "[green]configured[/green]" if client else f"[yellow]not configured[/yellow]: {reason}",
        client.label if client else "",
        "no" if settings.provider == "ollama" else "yes",
    )
    console.print(table)


@llm_app.command("check")
def llm_check(
    model: str | None = typer.Option(None, "--model", help="Test this model instead of SCAI_LLM_MODEL."),
    provider: str | None = typer.Option(None, "--provider", help="gemini or ollama."),
    all_models: bool = typer.Option(False, "--all", help="List every available model."),
) -> None:
    """Check that your API key works, list available models, and send one tiny test request."""
    settings = LLMSettings.from_env(model=model, provider=provider)
    settings.cache_dir = None  # always a live request
    console.print(f"Provider: [bold]{settings.provider}[/bold]")
    console.print(f"Model:    [bold]{settings.resolved_model}[/bold]")
    if settings.provider == "gemini":
        masked = f"...{settings.api_key[-4:]}" if settings.api_key else "[red]missing[/red]"
        console.print(f"API key:  {masked}")

    client, reason = build_client(settings)
    if client is None:
        console.print(f"[red]Not configured:[/red] {reason}")
        raise typer.Exit(1)

    try:
        models = client.list_models()
    except (LLMError, NotImplementedError) as exc:
        models = []
        console.print(f"[yellow]Could not list models:[/yellow] {exc}")
    if models and all_models:
        console.print(f"Models available to you ({len(models)}):")
        for name in models:
            console.print(f"  {name}")
    elif models:
        shown = _suggested_models(models)
        console.print(
            f"Models available to you ({len(models)} total), e.g.: " + ", ".join(shown[:10]) + "  (--all for every one)"
        )

    with console.status("Sending a test request..."):
        try:
            reply = client.complete_json(PING_SYSTEM, PING_USER, PingResponse)
        except LLMError as exc:
            console.print(f"[red]Test request failed:[/red] {exc}")
            if models:
                lite = [m for m in _suggested_models(models) if "lite" in m][:3]
                hint = f" Lite models are usually less busy, e.g. {', '.join(lite)}." if lite else ""
                console.print(
                    f"Try another model:  securecodeai llm check --model <name>.{hint} "
                    "When one works, add  SCAI_LLM_MODEL=<name>  to your .env file."
                )
            raise typer.Exit(1) from exc
    version = client.usage.model_version or settings.resolved_model
    console.print(f"[green]Success.[/green] The model replied '{reply.status}' (version: {version}).")
    console.print("You can now run:  securecodeai scan <folder> --llm")


def _suggested_models(models: list[str]) -> list[str]:
    """Text models first: skip image, audio, embedding and similar specialised models."""
    skip = ("image", "tts", "audio", "live", "embedding", "robotics", "transcribe", "omni", "veo", "imagen")
    text_models = [m for m in models if not any(s in m for s in skip)]
    return sorted(text_models, key=lambda m: ("flash" not in m, "preview" in m, m)) or models


@app.command()
def fix(
    path: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True, help="Project folder to fix."),
    checks: Path | None = typer.Option(
        None, "--checks", help="Folder of attack + feature checks. Default: <folder>_checks next to it, if present."
    ),
    expected: Path | None = typer.Option(
        None, "--expected", help="Ground-truth JSON that names each issue. Default: <folder>/expected.json, if present."
    ),
    from_scan: Path | None = typer.Option(
        None, "--from-scan", exists=True, help="Fix the issues in a saved `scan --json` report instead of scanning."
    ),
    llm_detect: bool = typer.Option(
        False, "--llm-detect", help="Let the AI reviewer look for issues too (finds e.g. missing ownership checks)."
    ),
    issue: list[str] = typer.Option([], "--issue", "-i", help="Only fix this issue id. Repeatable."),
    min_severity: Severity = typer.Option(Severity.MEDIUM, "--min-severity", help="Skip issues below this."),
    attempts: int = typer.Option(3, "--attempts", min=1, max=10, help="Tries per issue before giving up."),
    sandbox: SandboxKind = typer.Option(
        SandboxKind.docker, "--sandbox", help="docker (isolated), local (NOT isolated, own code only) or none."
    ),
    image: str = typer.Option(DEFAULT_IMAGE, "--image", help="Docker image for the sandbox."),
    independent: bool = typer.Option(
        False, "--independent", help="Fix every issue starting from the original code (for experiments)."
    ),
    offline: bool = typer.Option(False, "--offline", help="Skip anything that needs the internet (dependency issues)."),
    strict: bool = typer.Option(
        False, "--strict", help="Reject a fix if a scanner still reports the issue, even when the attack is blocked."
    ),
    out: Path = typer.Option(Path("scai-fixes"), "--out", "-o", help="Where to save the report and patches."),
    details: bool = typer.Option(False, "--details", "-d", help="Show every attempt, gate and diff."),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Override SCAI_LLM_MODEL for this run."),
    llm_provider: str | None = typer.Option(None, "--llm-provider", help="gemini or ollama."),
    no_llm_cache: bool = typer.Option(False, "--no-llm-cache", help="Ask the AI again instead of reusing answers."),
) -> None:
    """Fix the issues in a project and verify every fix. Your folder is never changed."""
    from securecodeai.groundtruth import GroundTruth

    if checks is None and (path.parent / f"{path.name}_checks").is_dir():
        checks = path.parent / f"{path.name}_checks"
        console.print(f"[dim]Using checks from {checks}[/dim]")
    if expected is None and (path / "expected.json").is_file():
        expected = path / "expected.json"
        console.print(f"[dim]Using issue names from {expected}[/dim]")
    if checks is not None and not checks.is_dir():
        console.print(f"[red]--checks folder not found: {checks}[/red]")
        raise typer.Exit(2)

    box: Sandbox | None = None
    if sandbox == SandboxKind.docker and checks is not None:
        box = DockerSandbox(image=image)
    elif sandbox == SandboxKind.local and checks is not None:
        console.print(
            "[bold yellow]Warning:[/bold yellow] --sandbox local runs the code and the attacks directly on this "
            "computer with no isolation. Only use it on code you trust (like the practice app)."
        )
        box = LocalSandbox()
    if box is not None:
        reason = box.unavailable_reason()
        if reason:
            console.print(f"[red]The {box.name} sandbox is not ready:[/red] {reason}")
            console.print("Fix that, or run with --sandbox none to verify with the scanners only.")
            raise typer.Exit(2)
    elif checks is None:
        console.print("[yellow]No checks folder: fixes can only be verified by re-scanning.[/yellow]")

    settings = LLMSettings.from_env(model=llm_model, provider=llm_provider)
    if no_llm_cache:
        settings.cache_dir = None
    client, reason = build_client(settings)
    if client is None:
        console.print(f"[yellow]No AI model:[/yellow] {reason}. Only dependency issues can be fixed.")

    if from_scan:
        result = ScanResult.model_validate_json(from_scan.read_text(encoding="utf-8"))
    else:
        llm_options = None
        if llm_detect and client is not None:
            llm_options = LLMOptions(client=client, detect=True, triage=False, max_chars=settings.max_chars)
        with console.status("Scanning for issues...", spinner="dots"):
            result = run_scan(path, DEFAULT_TOOLS, offline=offline, llm=llm_options)

    repairer = Repairer(
        path,
        result,
        client,
        sandbox=box,
        checks_dir=checks,
        truth=GroundTruth.load(expected) if expected else None,
        options=RepairOptions(
            attempts=attempts,
            min_severity=min_severity,
            only=issue,
            independent=independent,
            offline=offline,
            strict=strict,
        ),
        progress=lambda message: console.print(f"[dim]{message}[/dim]"),
        max_chars=settings.max_chars,
    )
    if not repairer.select():
        console.print("[green]Nothing to fix at or above the selected severity.[/green]")
        return

    workdir = Path(tempfile.mkdtemp(prefix="scai-fix-"))
    try:
        report = repairer.run(workdir)
        render_repair(report, console, details=details)
        written = save_outputs(report, workdir, out)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    console.print()
    console.print(f"Report: {written['report']}")
    if "patched" in written:
        console.print(f"Fully patched copy (verified fixes only): {written['patched']}")
        console.print(f"All verified fixes as one patch: {written['combined']}")
    if "review" in written:
        console.print(f"[yellow]Fixes that could not be verified (review by hand): {written['review']}[/yellow]")
    console.print("[dim]Your original folder was not changed.[/dim]")


@sandbox_app.command("build")
def sandbox_build(image: str = typer.Option(DEFAULT_IMAGE, "--image", help="Name for the image.")) -> None:
    """Build the Docker image the sandbox uses (needs internet; do this once)."""
    console.print(f"Building {image} (this downloads about 150 MB the first time)...")
    proc = build_image(image)
    if proc.returncode != 0:
        console.print("[red]Build failed.[/red] Is Docker installed and running? Try:  docker run hello-world")
        raise typer.Exit(1)
    console.print("[green]Done.[/green] Check it with:  securecodeai sandbox check")


@sandbox_app.command("check")
def sandbox_check(image: str = typer.Option(DEFAULT_IMAGE, "--image", help="Image to test.")) -> None:
    """Prove the sandbox is sealed: no network, read-only app, not root."""
    from securecodeai.fixing.sandbox import SANDBOX_DIR

    box = DockerSandbox(image=image)
    reason = box.unavailable_reason()
    if reason:
        console.print(f"[red]Not ready:[/red] {reason}")
        raise typer.Exit(1)
    probe = SANDBOX_DIR / "probe"
    with console.status("Starting a sandbox container..."):
        run = box.run_checks(probe / "app", probe / "checks")
    if not run.ok:
        console.print(f"[red]The sandbox could not run the probe:[/red] {run.error}")
        raise typer.Exit(1)
    table = Table(show_edge=False)
    table.add_column("Check")
    table.add_column("Result")
    for name, outcome in sorted(run.outcomes.items()):
        label = name.removeprefix("test_").replace("_", " ")
        table.add_row(label, "[green]ok[/green]" if outcome.passed else f"[red]FAILED[/red] {outcome.message}")
    console.print(table)
    if all(o.passed for o in run.outcomes.values()):
        console.print(f"[green]The sandbox is sealed[/green] ({run.duration_s:.1f}s per run).")
    else:
        raise typer.Exit(1)


@app.command()
def version() -> None:
    """Print the SecureCodeAI version."""
    console.print(__version__)


if __name__ == "__main__":
    app()
