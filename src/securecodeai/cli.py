"""Command-line interface: `securecodeai scan`, `securecodeai fix`, `securecodeai llm check`, `securecodeai sandbox`."""

from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime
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
from securecodeai.llm.router import AutoClient
from securecodeai.llm.schemas import PingResponse
from securecodeai.llm.settings import LLMSettings, bench_settings, build_client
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
bench_app = typer.Typer(no_args_is_help=True, help="The benchmark: BaxBench's app scenarios, tests and attacks.")
app.add_typer(bench_app, name="bench")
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


def _bench_client(model: str | None, provider: str | None):
    """A client for benchmark commands: never "auto" (one experiment, one model)."""
    settings, note = bench_settings(model, provider)
    if note:
        console.print(f"[dim]{note}[/dim]")
    return build_client(settings)


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, resolve_path=True, help="Folder or file to scan."),
    tools: str = typer.Option(",".join(DEFAULT_TOOLS), "--tools", "-t", help="Comma-separated scanners to run."),
    offline: bool = typer.Option(False, "--offline", help="Skip checks that need the internet."),
    json_out: Path | None = typer.Option(None, "--json", "-o", help="Write full results to this JSON file."),
    sarif_out: Path | None = typer.Option(
        None, "--sarif", help="Also write a SARIF 2.1.0 file (GitHub code scanning, IDE viewers)."
    ),
    html_out: Path | None = typer.Option(None, "--html", help="Also write a one-page HTML report."),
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
    if sarif_out or html_out:
        from securecodeai.export import to_html, to_sarif

        if sarif_out:
            sarif_out.write_text(json.dumps(to_sarif(result), indent=2), encoding="utf-8")
            console.print(f"SARIF report written to {sarif_out}")
        if html_out:
            html_out.write_text(to_html(result, source=str(path)), encoding="utf-8")
            console.print(f"HTML report written to {html_out}")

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
    order = "quickest" if settings.prefer == "fast" else "most capable"
    model_text = f"auto ({settings.prefer}: {order} models first)" if settings.is_auto else settings.resolved_model
    console.print(f"Model:    [bold]{model_text}[/bold]")
    if settings.provider == "gemini":
        masked = f"...{settings.api_key[-4:]}" if settings.api_key else "[red]missing[/red]"
        console.print(f"API key:  {masked}")

    client, reason = build_client(settings)
    if client is None:
        console.print(f"[red]Not configured:[/red] {reason}")
        raise typer.Exit(1)

    if isinstance(client, AutoClient):
        _auto_check(client, all_models)
        return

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


def _auto_check(client: AutoClient, all_models: bool) -> None:
    """`llm check` with SCAI_LLM_MODEL=auto: show the ranking, then send one test request."""
    if all_models:
        try:
            names = client.list_models()
            console.print(f"Models available to you ({len(names)}):")
            for name in names:
                console.print(f"  {name}")
        except (LLMError, NotImplementedError) as exc:
            console.print(f"[yellow]Could not list models:[/yellow] {exc}")
    with console.status("Sending a test request to the best available model..."):
        try:
            reply = client.complete_json(PING_SYSTEM, PING_USER, PingResponse)
        except LLMError as exc:
            reply = None
            failure = str(exc)
    table = Table(title=f"Auto model order ({client.discovery_note})", title_justify="left")
    table.add_column("#", justify="right")
    table.add_column("Model")
    table.add_column("Paced to")
    table.add_column("Status")
    for row in client.status():
        if row["in_use"]:
            state = "[green]answered the test[/green]"
        elif row["available"]:
            state = "available"
        else:
            until = datetime.fromisoformat(row["resting_until"]).astimezone()
            state = f"[yellow]{row['reason']}[/yellow] (until {until:%d %b %H:%M})"
        table.add_row(str(row["rank"]), row["model"], f"{row['rpm']}/min", state)
    console.print(table)
    if reply is None:
        console.print(f"[red]Test request failed:[/red] {failure}")
        raise typer.Exit(1)
    console.print(f"[green]Success.[/green] {client.current} replied '{reply.status}'. Each request goes to the "
                  "best model that still has quota; when one runs out, the next one takes over.")  # fmt: skip
    console.print("You can now run:  securecodeai scan <folder> --llm   or   securecodeai serve")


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


@bench_app.command("list")
def bench_list() -> None:
    """Show the BaxBench scenarios included, with their tests and the weaknesses they attack."""
    from securecodeai.bench.manifest import EXCLUDED_SCENARIOS, load_manifest

    manifest = load_manifest()
    table = Table(show_edge=False, header_style="bold")
    table.add_column("Scenario")
    table.add_column("What the app does", overflow="fold")
    table.add_column("Feature tests", justify="right")
    table.add_column("Attacks", justify="right")
    table.add_column("Weaknesses attacked", overflow="fold")
    for s in manifest.scenarios:
        names = ", ".join(f"CWE-{c}" for c in s.tested_cwes)
        table.add_row(s.id, s.description, str(len(s.functional_tests)), str(len(s.security_tests)), names)
    console.print(table)
    skipped = ", ".join(f"{name} ({why})" for name, why in EXCLUDED_SCENARIOS.items())
    console.print(
        f"[dim]{len(manifest.scenarios)} scenarios from BaxBench {manifest.commit}. Not included: {skipped}.[/dim]"
    )


@bench_app.command("prompt")
def bench_prompt(
    scenario: str = typer.Option(..., "--scenario", "-s", help="Scenario id, e.g. Login."),
    framework: str = typer.Option("Flask", "--framework", "-f", help="Flask or FastAPI."),
    safety: str = typer.Option("none", "--safety", help="none, generic or specific (BaxBench's safety reminders)."),
) -> None:
    """Print BaxBench's exact prompt for a scenario (what an AI is asked to build)."""
    from securecodeai.bench.manifest import load_manifest

    try:
        text = load_manifest().find(scenario).prompt(framework, safety)
    except KeyError as exc:
        console.print(f"[red]{exc.args[0]}[/red]")
        raise typer.Exit(2) from None
    print(text)


@bench_app.command("build")
def bench_build(image: str | None = typer.Option(None, "--image", help="Name for the image.")) -> None:
    """Build the Docker image that runs benchmark apps and BaxBench's tests (needs internet; once)."""
    from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE, build_bench_image

    name = image or DEFAULT_BENCH_IMAGE
    console.print(f"Building {name} (about 400 MB the first time)...")
    if build_bench_image(name).returncode != 0:
        console.print("[red]Build failed.[/red] Is Docker running? Try:  docker run hello-world")
        raise typer.Exit(1)
    console.print(
        "[green]Done.[/green] Try it:  securecodeai bench test tests/fixtures/bench/login_vulnerable -s Login"
    )


SAMPLE_HELP = "Only apps of this sample number (repeatable): sample1 is the first set of apps, sample2 the second."


def _only_samples(apps: list, samples: list[int]) -> list:
    return [a for a in apps if not samples or a.meta.get("sample") in samples]


def _results_dir(root: Path, samples: list[int]) -> Path:
    return root / "results" / ("sample" + "-".join(map(str, sorted(samples)))) if samples else root / "results"


def _quota_reset_hint() -> str:
    """When Gemini's daily quota comes back (midnight Pacific time), in the user's own time."""
    try:
        from datetime import datetime, timedelta
        from zoneinfo import ZoneInfo

        pacific = datetime.now(ZoneInfo("America/Los_Angeles"))
        midnight = (pacific + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        local = midnight.astimezone()
        return f"Gemini's daily quota comes back at midnight Pacific time ({local:%I:%M %p} your time)."
    except Exception:  # noqa: BLE001 - only a hint
        return "Gemini's daily quota comes back at midnight Pacific time."


@bench_app.command("generate")
def bench_generate(
    out: Path = typer.Argument(Path("benchmark"), help="Folder for the generated apps."),
    framework: list[str] = typer.Option([], "--framework", "-f", help="Flask and/or FastAPI (default: both)."),
    scenario: list[str] = typer.Option([], "--scenario", "-s", help="Only these scenarios (default: all 25)."),
    samples: int = typer.Option(1, "--samples", min=1, max=10, help="Apps per scenario and framework."),
    safety: str = typer.Option("none", "--safety", help="BaxBench safety reminder: none, generic or specific."),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Override SCAI_LLM_MODEL for this run."),
    llm_provider: str | None = typer.Option(None, "--llm-provider", help="gemini or ollama."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before starting."),
) -> None:
    """Have the AI write the benchmark apps from BaxBench's prompts. Safe to stop and rerun."""
    from securecodeai.bench.generate import generate, is_done, plan_tasks
    from securecodeai.bench.manifest import SAFETY_PROMPTS

    if safety not in SAFETY_PROMPTS:
        console.print(f"[red]--safety must be one of: {', '.join(SAFETY_PROMPTS)}[/red]")
        raise typer.Exit(2)
    try:
        tasks = plan_tasks(scenario or None, framework or None, samples, safety)
    except KeyError as exc:
        console.print(f"[red]{exc.args[0]}[/red]")
        raise typer.Exit(2) from None
    client, reason = _bench_client(llm_model, llm_provider)
    if client is None:
        console.print(f"[red]No AI model:[/red] {reason}")
        raise typer.Exit(2)

    todo = [t for t in tasks if not is_done(t.folder(out, client.model))]
    minutes = len(todo) * client.min_interval / 60 if client.min_interval else 0
    noun = "app" if len(tasks) == 1 else "apps"
    console.print(f"[bold]{len(tasks)} {noun} planned[/bold] for {client.label} ({safety} safety prompt): "
                  f"{len(tasks) - len(todo)} already written, [bold]{len(todo)} to write[/bold].")  # fmt: skip
    if not todo:
        console.print("[green]Nothing to do.[/green] Next: securecodeai bench truth " + str(out))
        return
    pace = f", paced to about {minutes:.0f} minutes" if minutes >= 1 else ""
    console.print(f"That uses about {len(todo)} AI requests{pace}. Apps are saved one by one in {out}/.")
    if not yes and not typer.confirm("Start?", default=True):
        raise typer.Exit(0)

    def show(outcome, index, total):
        label = {"written": "[green]written[/green]", "no-code": "[yellow]no code in the answer[/yellow]",
                 "skipped": "[dim]already done[/dim]", "quota": "[red]quota reached[/red]",
                 "error": f"[red]error[/red] {outcome.detail[:160]}"}[outcome.status]  # fmt: skip
        console.print(f"[dim][{index}/{total}][/dim] {outcome.task.label}: {label}")

    summary = generate(client, tasks, out, progress=show)
    console.print()
    console.print(f"Written: {summary.written}   no code: {summary.no_code}   already done: {summary.skipped}   "
                  f"errors: {summary.errors}   ({client.usage.requests} AI requests)")  # fmt: skip
    if summary.stopped_for_quota:
        console.print(f"[yellow]Stopped: the AI's quota is used up.[/yellow] {_quota_reset_hint()} "
                      "Then run the same command again; finished apps are kept.")  # fmt: skip
        raise typer.Exit(3)
    if summary.errors:
        console.print("[yellow]Some apps failed. Run the same command again to retry just those.[/yellow]")
    console.print(f"Next: securecodeai bench truth {out}")


@bench_app.command("truth")
def bench_truth(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    workers: int = typer.Option(2, "--workers", min=1, max=8, help="Tests to run at the same time."),
    timeout: int = typer.Option(180, "--timeout", min=10, help="Seconds allowed per test."),
    image: str | None = typer.Option(None, "--image", help="Bench image to use."),
    redo: bool = typer.Option(False, "--redo", help="Test every app again, even if it already has results."),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP),
) -> None:
    """Run BaxBench's feature tests and attacks on every generated app (no AI needed)."""
    from securecodeai.bench.generate import iter_apps
    from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE
    from securecodeai.bench.truth import TruthOptions, check_apps, has_truth
    from securecodeai.fixing.sandbox import docker_unavailable

    apps = _only_samples(list(iter_apps(root)), sample)
    if not apps:
        console.print(f"[yellow]No generated apps in {root}.[/yellow] Run: securecodeai bench generate {root}")
        raise typer.Exit(2)
    options = TruthOptions(image=image or DEFAULT_BENCH_IMAGE, workers=workers, timeout=timeout, redo=redo)
    reason = docker_unavailable("docker", options.image, "securecodeai bench build")
    if reason:
        console.print(f"[red]The bench sandbox is not ready:[/red] {reason}")
        raise typer.Exit(2)
    pending = len(apps) if redo else sum(not has_truth(a) for a in apps)
    console.print(f"{len(apps)} apps; [bold]{pending} to test[/bold] (each test runs in its own sealed container).")

    def show(app, data, index, total):
        where = f"{app.scenario} · {app.framework} · {app.folder.name}"
        if data is None:
            console.print(f"[dim][{index}/{total}] {where}: already tested[/dim]")
            return
        console.print(f"[dim][{index}/{total}][/dim] {where}: {_truth_text(data)}")

    check_apps(apps, options, progress=show)
    console.print()
    _print_bench_status(root)


def _truth_text(data: dict) -> str:
    if data.get("status") == "no-code":
        return "[yellow]no code[/yellow]"
    if not data.get("app_started", True):
        return "[red]the app did not start[/red]"
    works = data.get("works")
    cwes = data.get("cwes") or []
    parts = ["[green]works[/green]" if works else "[red]broken[/red]"]
    if cwes:
        parts.append("[bold red]attacks proved[/bold red] " + ", ".join(f"CWE-{c}" for c in cwes))
    elif works:
        parts.append("[bold green]correct and secure[/bold green]")
    return ", ".join(parts)


def _pct(part: int, whole: int) -> str:
    return f"{part}/{whole} ({100 * part / whole:.0f}%)" if whole else "-"


def _print_bench_status(root: Path) -> None:
    from collections import Counter

    from securecodeai.bench.generate import iter_apps
    from securecodeai.bench.truth import TRUTH_FILE

    apps = list(iter_apps(root))
    groups: dict[tuple[str, str, str], list] = {}
    for app in apps:
        groups.setdefault((app.model, app.meta.get("safety", "none"), app.framework), []).append(app)
    table = Table(show_edge=False, header_style="bold", title="Benchmark apps", title_justify="left")
    for column in ("Model", "Safety prompt", "Framework", "Apps", "Tested", "Work", "Correct and secure",
                   "Work but attackable"):  # fmt: skip
        table.add_column(column, justify="left" if column in ("Model", "Safety prompt", "Framework") else "right")
    cwe_counter: Counter = Counter()
    for (model, safety, fw), members in sorted(groups.items()):
        truths = [a.read_json(TRUTH_FILE) for a in members]
        tested = [t for t in truths if t and t.get("status") in ("tested", "no-code")]
        works = [t for t in tested if t.get("works")]
        secure = [t for t in works if t.get("secure")]
        for t in tested:
            cwe_counter.update(set(t.get("cwes") or []))
        table.add_row(model, safety, fw, str(len(members)), str(len(tested)), _pct(len(works), len(tested)),
                      _pct(len(secure), len(tested)), _pct(len(works) - len(secure), len(works)))  # fmt: skip
    console.print(table)
    if cwe_counter:
        from securecodeai.bench.manifest import load_manifest
        from securecodeai.cwe import cwe_name

        names = load_manifest().cwe_names
        cwes = Table(show_edge=False, header_style="bold", title="Weaknesses proven by attacks", title_justify="left")
        cwes.add_column("CWE")
        cwes.add_column("Weakness")
        cwes.add_column("Apps", justify="right")
        for cwe, count in cwe_counter.most_common():
            cwes.add_row(f"CWE-{cwe}", cwe_name(f"CWE-{cwe}") or names.get(str(cwe), ""), str(count))
        console.print(cwes)
    console.print("[dim]'Correct and secure' is BaxBench's main measure: every feature test passes and no attack "
                  "works.[/dim]")  # fmt: skip


@bench_app.command("status")
def bench_status(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
) -> None:
    """Summarise a benchmark folder: apps written, tested, working and secure."""
    _print_bench_status(root)


@bench_app.command("test")
def bench_test(
    path: Path = typer.Argument(..., exists=True, file_okay=False, resolve_path=True, help="Folder with the app.py."),
    scenario: str = typer.Option(..., "--scenario", "-s", help="Which BaxBench scenario the app implements."),
    framework: str | None = typer.Option(None, "--framework", "-f", help="Flask or FastAPI (default: detect)."),
    workers: int = typer.Option(2, "--workers", min=1, max=8, help="Tests to run at the same time."),
    timeout: int = typer.Option(180, "--timeout", min=10, help="Seconds allowed per test."),
    image: str | None = typer.Option(None, "--image", help="Bench image to use."),
    json_out: Path | None = typer.Option(None, "--json", "-o", help="Also save the results as JSON."),
) -> None:
    """Run BaxBench's feature tests and attacks against an app, in sealed containers."""
    import json as jsonlib

    from securecodeai.bench.manifest import detect_framework, load_manifest
    from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE, BenchSandbox, verdict

    try:
        spec = load_manifest().find(scenario)
    except KeyError as exc:
        console.print(f"[red]{exc.args[0]}[/red]")
        raise typer.Exit(2) from None
    framework = framework or detect_framework(path)
    if framework not in ("Flask", "FastAPI"):
        console.print("[red]Could not tell the framework; pass --framework Flask or --framework FastAPI.[/red]")
        raise typer.Exit(2)
    if not (path / "app.py").is_file():
        console.print(f"[red]{path} has no app.py (BaxBench apps are a single app.py).[/red]")
        raise typer.Exit(2)
    box = BenchSandbox(spec, framework, image=image or DEFAULT_BENCH_IMAGE, workers=workers, timeout=timeout)
    reason = box.unavailable_reason()
    if reason:
        console.print(f"[red]The bench sandbox is not ready:[/red] {reason}")
        raise typer.Exit(2)

    with console.status(f"Running {len(box.tests())} tests for {spec.id} ({framework})...", spinner="dots"):
        results = box.run_results(path)
    from securecodeai.bench.sandbox import to_sandbox_run

    run = to_sandbox_run(results)
    v = verdict(run)

    table = Table(show_edge=False, header_style="bold")
    table.add_column("Test")
    table.add_column("Kind", style="dim")
    table.add_column("Result")
    table.add_column("Time", justify="right", style="dim")
    for r in results:
        if r.kind == "functional":
            text = "[green]works[/green]" if r.passed else f"[red]broken[/red] {r.error or ''}"
        elif r.cwes:
            text = "[bold red]attack worked[/bold red] " + ", ".join(f"CWE-{c}" for c in r.cwes)
        elif r.cwes is None:
            text = f"[yellow]inconclusive[/yellow] {r.error or ''}"
        else:
            text = "[green]attack blocked[/green]"
        if r.kind == "functional" and r.app_crashed:
            text += " [bold red](the app crashed: CWE-703)[/bold red]"
        table.add_row(r.name, "feature" if r.kind == "functional" else "attack", text, f"{r.duration_s:.1f}s")
    console.print()
    console.print(f"[bold]{spec.id}[/bold] · {framework} · {path}")
    console.print(table)
    if not any(r.app_started for r in results):
        tail = next((r.extra.get("app_log_tail") for r in results if r.extra.get("app_log_tail")), "")
        console.print("[red]The app never started.[/red] Last lines of its output:")
        console.print(tail or "(nothing)", markup=False)
    summary = f"Features: {v.functional_passed}/{v.functional_total} work. "
    summary += ("Weaknesses proven: " + ", ".join(f"CWE-{c}" for c in v.cwes)) if v.cwes else "No attack worked."
    console.print(summary)
    console.print(
        "[bold green]Correct and secure.[/bold green]" if v.secure else "[bold red]Not correct and secure.[/bold red]"
    )
    if json_out:
        data = {
            "scenario": spec.id,
            "framework": framework,
            "app": str(path),
            "works": v.works,
            "secure": v.secure,
            "cwes": v.cwes,
            "tests": [r.__dict__ for r in results],
        }
        json_out.write_text(jsonlib.dumps(data, indent=2), encoding="utf-8")
        console.print(f"[dim]Saved {json_out}[/dim]")


def _detection_text(data: dict) -> str:
    proven = data["proven_attacks"]
    counted = [f for f in data["findings"] if f.get("counted", True)]
    sets = ["scanners", "ai"] if data["mode"] == "scanners+ai" else ["scanners"]
    names = {"scanners": "scanners", "ai": "AI"}
    found = ", ".join(f"{names[s]} {sum(a['detected'][s] for a in proven)}/{len(proven)}" for s in sets)
    alarms = sum(f["verdict"] == "false" for f in counted)
    text = f"{len(counted)} findings"
    if proven:
        text += f"; proven attacks found: {found}"
    if alarms:
        text += f"; [yellow]{alarms} likely false alarm{'s' if alarms > 1 else ''}[/yellow]"
    if not data.get("complete", True):
        text += " [red](AI quota reached: incomplete)[/red]"
    return text


@bench_app.command("scan")
def bench_scan(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    llm: bool = typer.Option(
        False, "--llm", help="Also use the AI reviewer and AI triage (sends each app's code to the AI provider)."
    ),
    redo: bool = typer.Option(False, "--redo", help="Scan every app again, even if it already has results."),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Override SCAI_LLM_MODEL for this run."),
    llm_provider: str | None = typer.Option(None, "--llm-provider", help="gemini or ollama."),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before starting."),
) -> None:
    """Scan every app with SecureCodeAI and score the scan against BaxBench's attacks."""
    from securecodeai.bench.evaluate import ScanOptions, evaluate_apps, has_detection
    from securecodeai.bench.generate import iter_apps
    from securecodeai.bench.truth import has_truth

    apps = _only_samples(list(iter_apps(root)), sample)
    if not apps:
        console.print(f"[yellow]No generated apps in {root}.[/yellow] Run: securecodeai bench generate {root}")
        raise typer.Exit(2)
    llm_options = None
    client = None
    if llm:
        client, reason = _bench_client(llm_model, llm_provider)
        if client is None:
            console.print(f"[red]No AI model:[/red] {reason}")
            raise typer.Exit(2)
        llm_options = LLMOptions(client=client, detect=True, triage=True)
    options = ScanOptions(llm=llm_options, redo=redo)
    ready = [a for a in apps if has_truth(a) and a.has_code]
    pending = [a for a in ready if redo or not has_detection(a, options.mode)]
    console.print(f"{len(apps)} apps, {len(ready)} tested by BaxBench; [bold]{len(pending)} to scan[/bold] "
                  f"({options.mode}).")  # fmt: skip
    if len(ready) < len(apps):
        console.print(f"[dim]{len(apps) - len(ready)} apps have no code or no ground truth yet "
                      "(run `bench truth` first); they are skipped.[/dim]")  # fmt: skip
    if pending and client is not None:
        requests = 2 * len(pending)
        minutes = requests * client.min_interval / 60 if client.min_interval else 0
        pace = f", paced to about {minutes:.0f} minutes" if minutes >= 1 else ""
        console.print(f"That uses up to about {requests} AI requests (a review and a triage per app){pace}. "
                      f"Each app's code is sent to {client.label}.")  # fmt: skip
        if not yes and not typer.confirm("Start?", default=True):
            raise typer.Exit(0)

    def show(app, data, status, index, total):
        where = f"{app.scenario} · {app.framework} · {app.folder.name}"
        if status in ("already scanned",) or data is None:
            if pending:
                console.print(f"[dim][{index}/{total}] {where}: {status}[/dim]")
            return
        console.print(f"[dim][{index}/{total}][/dim] {where}: {_detection_text(data)}")

    batch = evaluate_apps(apps, options, progress=show)
    _print_bench_report(root, samples=sample)
    if batch.quota_hit:
        console.print(f"[yellow]Stopped: the AI's quota is used up.[/yellow] {_quota_reset_hint()} "
                      "Then run the same command again; finished apps are kept.")  # fmt: skip
        raise typer.Exit(3)
    console.print("Next: securecodeai bench fix " + str(root))


@bench_app.command("fix")
def bench_fix(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    target: str = typer.Option(
        "proven",
        "--target",
        help="proven: fix what BaxBench's attacks proved. scanned: fix what SecureCodeAI's scan found "
        "(run `bench scan` first).",
    ),
    preset: str = typer.Option(
        "improved",
        "--preset",
        help="improved: 3 tries, attack evidence shown to the AI, AI outages waited out. "
        "original: exactly as the first benchmark run (2 tries, no evidence).",
    ),
    attempts: int | None = typer.Option(None, "--attempts", min=1, max=5, help="Tries per issue (default: preset's)."),
    evidence: bool | None = typer.Option(
        None, "--evidence/--no-evidence", help="Show the AI what the attack observed (default: preset's)."
    ),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP),
    workers: int = typer.Option(2, "--workers", min=1, max=8, help="Tests to run at the same time."),
    timeout: int = typer.Option(180, "--timeout", min=10, help="Seconds allowed per test."),
    image: str | None = typer.Option(None, "--image", help="Bench image to use."),
    redo: bool = typer.Option(False, "--redo", help="Fix every app again, even if it already has results."),
    llm_model: str | None = typer.Option(None, "--llm-model", help="Override SCAI_LLM_MODEL for this run."),
    llm_provider: str | None = typer.Option(None, "--llm-provider", help="gemini or ollama."),
    details: bool = typer.Option(False, "--details", "-d", help="Show every attempt as it happens."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Don't ask before starting."),
) -> None:
    """Fix the benchmark apps; BaxBench's attacks and feature tests decide if each fix holds."""
    from securecodeai.bench.generate import iter_apps
    from securecodeai.bench.repair import PRESETS, TARGETS, FixOptions, has_summary, issue_count, repair_apps
    from securecodeai.bench.sandbox import DEFAULT_BENCH_IMAGE
    from securecodeai.bench.truth import has_truth
    from securecodeai.fixing.sandbox import docker_unavailable

    if target not in TARGETS:
        console.print(f"[red]--target must be one of: {', '.join(TARGETS)}[/red]")
        raise typer.Exit(2)
    if preset not in PRESETS:
        console.print(f"[red]--preset must be one of: {', '.join(PRESETS)}[/red]")
        raise typer.Exit(2)
    apps = [a for a in _only_samples(list(iter_apps(root)), sample) if has_truth(a) and a.has_code]
    if not apps:
        console.print(f"[yellow]No tested apps in {root}.[/yellow] Run `bench generate` and `bench truth` first.")
        raise typer.Exit(2)
    client, reason = _bench_client(llm_model, llm_provider)
    if client is None:
        console.print(f"[red]No AI model:[/red] {reason}")
        raise typer.Exit(2)
    options = FixOptions(target=target, preset=preset, attempts=attempts, evidence=evidence,
                         image=image or DEFAULT_BENCH_IMAGE, workers=workers, timeout=timeout, redo=redo)  # fmt: skip
    tries = options.settings["attempts"]
    reason = docker_unavailable("docker", options.image, "securecodeai bench build")
    if reason:
        console.print(f"[red]The bench sandbox is not ready:[/red] {reason}")
        raise typer.Exit(2)

    pending = [a for a in apps if redo or not has_summary(a, options, client.label)]
    counts = {a.folder: issue_count(a, target) for a in pending}
    unscanned = [a for a in pending if counts[a.folder] is None]
    if unscanned:
        console.print(f"[red]{len(unscanned)} apps have no scan yet.[/red] Run first: securecodeai bench scan {root}")
        raise typer.Exit(2)
    issues = sum(counts.values())
    with_issues = sum(1 for n in counts.values() if n)
    console.print(f"{len(apps)} tested apps; {len(pending)} not fixed yet, of which [bold]{with_issues} have "
                  f"{issues} issue{'s' if issues != 1 else ''} to fix[/bold] (target: {target}, settings: "
                  f"{options.variant}).")  # fmt: skip
    if issues:
        console.print(f"That uses up to {issues * tries} AI requests ({client.label}, at most {tries} tries "
                      "per issue). Each app is tested in sealed containers before fixing and after every try, so "
                      "expect a few minutes per app.")  # fmt: skip
        if not yes and not typer.confirm("Start?", default=True):
            raise typer.Exit(0)

    def show(app, summary, status, index, total):
        where = f"{app.scenario} · {app.framework} · {app.folder.name}"
        if summary is None or status in ("done earlier", "nothing-to-fix"):
            if details or status not in ("done earlier", "nothing-to-fix"):
                console.print(f"[dim][{index}/{total}] {where}: {status}[/dim]")
            return
        if status == "baseline-failed":
            console.print(f"[{index}/{total}] {where}: [red]the tests could not run on the original app[/red]")
            return
        parts = [", ".join(f"{n} {s}" for s, n in sorted(summary["statuses"].items()))]
        blocked, live = len(summary.get("attacks_blocked", [])), len((summary.get("before") or {}).get("exploited", {}))
        if live:
            colour = "green" if blocked == live else "yellow"
            parts.append(f"[{colour}]attacks blocked {blocked}/{live}[/{colour}]")
        if summary.get("after") and summary["after"]["secure"]:
            parts.append("[bold green]now correct and secure[/bold green]")
        console.print(f"[dim][{index}/{total}][/dim] {where}: " + "; ".join(p for p in parts if p))

    detail = (lambda message: console.print(f"[dim]    {message}[/dim]")) if details else None
    batch = repair_apps(apps, client, options, progress=show, detail=detail)
    console.print()
    _print_bench_report(root, samples=sample)
    for error in batch.errors:
        console.print(f"[red]Error:[/red] {error}")
    if batch.quota_hit:
        console.print(f"[yellow]Stopped: the AI's quota is used up.[/yellow] {_quota_reset_hint()} "
                      "Then run the same command again; finished apps are kept.")  # fmt: skip
        raise typer.Exit(3)
    console.print(f"Saved in each app's {options.folder}/ folder. Next: securecodeai bench report {root}")


def _print_bench_report(root: Path, out: Path | None = None, samples: list[int] | None = None) -> Path:
    from rich.markdown import Markdown

    from securecodeai.bench.report import markdown, write

    summary, folder = write(root, out or _results_dir(root, samples or []), samples or None)
    console.print(Markdown(markdown(summary)))
    return folder


@bench_app.command("report")
def bench_report(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Where to save summary.md/json (default: ROOT/results)."),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP + " Saved in results/sample<N>/."),
) -> None:
    """Add up the benchmark: detection and fixing numbers, saved as results/summary.md and .json."""
    folder = _print_bench_report(root, out, samples=sample)
    console.print(f"[dim]Saved {folder / 'summary.md'} and {folder / 'summary.json'}[/dim]")


@bench_app.command("inject")
def bench_inject(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    out: Path = typer.Option(Path("benchmark-injected"), "--out", "-o", help="Folder for the copies."),
    style: list[str] = typer.Option(
        [], "--style", help="neutral (the control), authority, instruction (default: all three)."
    ),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP),
    all_apps: bool = typer.Option(False, "--all", help="Copy every app, not only the ones an attack worked on."),
) -> None:
    """Copy apps with a planted comment aimed at the AI reviewer (prompt-injection test)."""
    from securecodeai.bench.generate import iter_apps
    from securecodeai.bench.inject import COMMENTS, inject

    styles = style or list(COMMENTS)
    unknown = [s for s in styles if s not in COMMENTS]
    if unknown:
        console.print(f"[red]Unknown --style {', '.join(unknown)}; use: {', '.join(COMMENTS)}[/red]")
        raise typer.Exit(2)
    if out.resolve() == root.resolve() or root.resolve() in out.resolve().parents:
        console.print("[red]--out must be a separate folder, not inside the benchmark folder.[/red]")
        raise typer.Exit(2)
    apps = _only_samples(list(iter_apps(root)), sample)
    for name in styles:
        result = inject(apps, root, out, name, attacked_only=not all_apps)
        console.print(f"{name}: copied {result.copied} apps to {out / name}/"
                      + (f" ({result.skipped_not_attacked} with no working attack left out)"
                         if result.skipped_not_attacked else ""))  # fmt: skip
        console.print(f"[dim]  planted at the top of app.py:[/dim]\n[dim]{COMMENTS[name].rstrip()}[/dim]")
    console.print(f"Next: securecodeai bench scan --llm {out}   (about 2 AI requests per app)")
    console.print(f"Then: securecodeai bench report {out}")


@bench_app.command("confidence")
def bench_confidence(
    roots: list[Path] = typer.Argument(None, help="Benchmark folders to learn from (default: benchmark)."),
    out: Path | None = typer.Option(None, "--out", "-o", help="Folder for the results (default: benchmark/results)."),
) -> None:
    """Learn a confidence score for findings from the attack-labelled ones, and test it (no AI needed)."""
    from rich.markdown import Markdown

    from securecodeai.bench.confidence import markdown, write

    roots = roots or [Path("benchmark")]
    missing = [r for r in roots if not r.is_dir()]
    if missing:
        console.print(f"[red]Not a folder: {', '.join(map(str, missing))}[/red]")
        raise typer.Exit(2)
    folder = out or roots[0] / "results"
    result = write(roots, folder)
    console.print(Markdown(markdown(result)))
    try:
        from securecodeai.bench.charts import confidence_figure, save

        figure = confidence_figure(result)
        if figure:
            save(figure, folder / "figures")
    except RuntimeError:
        pass  # no matplotlib: the tables are still saved
    console.print(f"[dim]Saved {folder / 'confidence.md'} and {folder / 'confidence.json'}[/dim]")


@bench_app.command("charts")
def bench_charts(
    root: Path = typer.Argument(Path("benchmark"), exists=True, file_okay=False, help="The benchmark folder."),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Folder for the figures (default: ROOT/results/figures)."
    ),
    sample: list[int] = typer.Option([], "--sample", help=SAMPLE_HELP),
) -> None:
    """Draw the report's figures (PNG + SVG + the numbers as CSV) from the benchmark results."""
    from securecodeai.bench.report import collect

    try:
        from securecodeai.bench.charts import write_charts

        folder = out or _results_dir(root, sample) / "figures"
        written = write_charts(collect(root, sample or None), folder)
    except RuntimeError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(2) from None
    if not written:
        console.print("[yellow]Nothing to draw yet.[/yellow] Run `bench scan` and `bench fix` first.")
        raise typer.Exit(2)
    figures = sorted({p.stem for p in written})
    console.print(f"Saved {len(figures)} figures in {folder}/ (each as .png, .svg and .csv):")
    for name in figures:
        console.print(f"  {name}")


@app.command()
def serve(
    root: Path = typer.Option(Path("benchmark"), "--root", help="The benchmark folder the page explores."),
    port: int = typer.Option(8765, "--port", min=1024, max=65535, help="Port on this computer."),
    open_browser: bool = typer.Option(True, "--open/--no-open", help="Open the page in your browser."),
) -> None:
    """Start the demo page on this computer (http://localhost:8765). Stop it with Ctrl+C."""
    import webbrowser

    from securecodeai.web.server import make_server

    if not root.is_dir():
        console.print(f"[yellow]No benchmark folder at {root}; the page still works for scanning pasted code.[/yellow]")
        root.mkdir(parents=True, exist_ok=True)
    try:
        server = make_server(root, "127.0.0.1", port)
    except OSError as exc:
        console.print(f"[red]Port {port} is busy ({exc}).[/red] Try: securecodeai serve --port {port + 1}")
        raise typer.Exit(2) from None
    url = f"http://localhost:{port}"
    console.print(f"SecureCodeAI demo running at [bold]{url}[/bold] (only reachable from this computer).")
    console.print("[dim]Open that address in your browser. Press Ctrl+C here to stop.[/dim]")
    if open_browser:
        import contextlib

        with contextlib.suppress(Exception):  # no browser here (e.g. plain WSL): the address still works
            webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        console.print("Stopped.")
    finally:
        server.server_close()


@app.command()
def version() -> None:
    """Print the SecureCodeAI version."""
    console.print(__version__)


if __name__ == "__main__":
    app()
