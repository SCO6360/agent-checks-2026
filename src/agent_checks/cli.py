"""Command line interface: `agent-checks scan|doctor|init|packs|providers`."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from agent_checks import __version__
from agent_checks.config import Settings, load_settings
from agent_checks.discovery import is_git_repo
from agent_checks.errors import AgentChecksError
from agent_checks.llm import build_provider, select_provider
from agent_checks.models import Severity
from agent_checks.packs.loader import discover_packs
from agent_checks.pipeline import ScanOptions, run_scan
from agent_checks.policy import gate, write_baseline
from agent_checks.reporting import FILE_FORMATS
from agent_checks.reporting.console import render
from agent_checks.scanners import REGISTRY

app = typer.Typer(
    help="Offline-first security review for local repos: free scanners + optional LLM.",
    no_args_is_help=True,
    add_completion=False,
)
packs_app = typer.Typer(help="Inspect policy packs.")
app.add_typer(packs_app, name="packs")
console = Console(stderr=True)


def _example_config() -> Path:
    here = Path(__file__).resolve().parent
    installed = here / "_data" / "agent-checks.example.toml"
    return (
        installed
        if installed.is_file()
        else here.parents[1] / "config" / "agent-checks.example.toml"
    )


def _fail(exc: Exception) -> typer.Exit:
    console.print(f"[bold red]error:[/] {escape(str(exc))}")
    return typer.Exit(2)


def _settings(path: Path, config: Path | None) -> Settings:
    try:
        return load_settings(path.resolve(), config)
    except AgentChecksError as exc:
        raise _fail(exc) from exc


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Repository to scan")] = Path("."),
    all_files: Annotated[
        bool, typer.Option("--all", help="Scan every file, not just the diff")
    ] = False,
    base: Annotated[str | None, typer.Option(help="Base ref for diff mode (default: main)")] = None,
    provider: Annotated[
        str | None,
        typer.Option(
            "--provider", "-p", help="ollama:<name> | anthropic | none (default: config chain)"
        ),
    ] = None,
    no_llm: Annotated[bool, typer.Option("--no-llm", help="Deterministic scanners only")] = False,
    allow_remote: Annotated[
        bool,
        typer.Option(
            "--allow-remote", help="Allow sending (redacted) code to a non-localhost model"
        ),
    ] = False,
    offline: Annotated[bool, typer.Option(help="Skip scanners that need the network")] = False,
    packs: Annotated[
        list[str] | None, typer.Option("--pack", help="Pack name (repeatable)")
    ] = None,
    scanners: Annotated[
        list[str] | None, typer.Option("--scanner", help="Only these scanners")
    ] = None,
    fail_on: Annotated[Severity | None, typer.Option(help="Exit 1 at/above this severity")] = None,
    fmt: Annotated[
        str, typer.Option("--format", "-f", help="console | json | sarif | md")
    ] = "console",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write report here")] = None,
    config: Annotated[Path | None, typer.Option(help="Config file path")] = None,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Ignore cached LLM results")] = False,
    no_baseline: Annotated[
        bool, typer.Option("--no-baseline", help="Show baselined findings")
    ] = False,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
) -> None:
    """Scan a repository. Exit code 0 = clean, 1 = findings at/above --fail-on, 2 = error."""
    settings = _settings(path, config)
    if all_files:
        settings.scan.mode = "all"
    if base:
        settings.scan.base_ref = base
    if offline:
        settings.scan.offline = True
    if packs:
        settings.packs = packs
    if scanners:
        settings.scan.scanners = scanners
    if fail_on:
        settings.policy.fail_on = fail_on
    if fmt != "console" and fmt not in FILE_FORMATS:
        raise _fail(ValueError(f"Unknown format {fmt}"))

    try:
        selection = select_provider(settings.llm, allow_remote, "none" if no_llm else provider)
    except AgentChecksError as exc:
        raise _fail(exc) from exc
    for note in selection.notes:
        console.print(f"[dim]llm: {escape(note)}[/]")

    opts = ScanOptions(
        root=path,
        settings=settings,
        provider=selection.provider,
        use_cache=not no_cache,
        apply_baseline=not no_baseline,
    )
    try:
        with console.status("scanning...") as status:
            result = run_scan(opts, progress=lambda m: status.update(escape(m)))
    except AgentChecksError as exc:
        raise _fail(exc) from exc
    for note in opts.notes:
        console.print(f"[yellow]warn:[/] {escape(note)}")

    if fmt == "console":
        render(result, console, verbose)
    else:
        text = FILE_FORMATS[fmt](result)
        if output:
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(text, encoding="utf-8")
            console.print(f"report written to {output}")
        else:
            typer.echo(text)
    if fmt == "console" and output:
        output.write_text(FILE_FORMATS["json"](result), encoding="utf-8")
    raise typer.Exit(gate(result.findings, settings.policy.fail_on))


@app.command()
def baseline(
    path: Annotated[Path, typer.Argument()] = Path("."),
    config: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Accept all current deterministic findings into the baseline (suppress them)."""
    settings = _settings(path, config)
    settings.scan.mode = "all"
    result = run_scan(ScanOptions(root=path, settings=settings, apply_baseline=False))
    target = result.root / settings.policy.baseline_file
    write_baseline(target, result.findings)
    console.print(f"baselined {len(result.findings)} findings -> {target}")


@app.command()
def doctor(
    path: Annotated[Path, typer.Argument()] = Path("."),
    config: Annotated[Path | None, typer.Option()] = None,
) -> None:
    """Show which scanners and LLM providers are available."""
    settings = _settings(path, config)
    t = Table(title=f"agent-checks {__version__}", title_justify="left")
    for col in ("component", "status", "detail"):
        t.add_column(col)
    t.add_row(
        "git repo",
        *(
            ("[green]yes[/]", str(path.resolve()))
            if is_git_repo(path)
            else ("[yellow]no[/]", "scanning plain directory")
        ),
    )
    for name, cls in REGISTRY.items():
        ok, detail = cls().available()
        net = " (needs network)" if cls.needs_network else ""
        t.add_row(
            f"scanner: {name}", "[green]ok[/]" if ok else "[dim]missing[/]", escape(detail + net)
        )
    specs = list(
        dict.fromkeys(
            [*settings.llm.chain, *(f"ollama:{n}" for n in settings.llm.ollama), "anthropic"]
        )
    )
    for spec in specs:
        try:
            prov = build_provider(spec, settings.llm)
            ok, detail = prov.healthcheck()
            label = prov.label
        except AgentChecksError as exc:
            ok, detail, label = False, str(exc), spec
        t.add_row(
            f"llm: {escape(label)}", "[green]ok[/]" if ok else "[red]unavailable[/]", escape(detail)
        )
    console.print(t)


@app.command()
def init(
    path: Annotated[Path, typer.Argument()] = Path("."),
    force: Annotated[bool, typer.Option()] = False,
) -> None:
    """Write a starter agent-checks.toml into a repository."""
    target = path / "agent-checks.toml"
    if target.exists() and not force:
        raise _fail(FileExistsError(f"{target} exists (use --force)"))
    target.write_text(_example_config().read_text(encoding="utf-8"), encoding="utf-8")
    console.print(f"wrote {target}")


@packs_app.command("list")
def packs_list(
    path: Annotated[Path, typer.Argument()] = Path("."),
    config: Annotated[Path | None, typer.Option()] = None,
    refresh: Annotated[bool, typer.Option(help="Re-pull git pack sources")] = False,
) -> None:
    """List available policy packs."""
    settings = _settings(path, config)
    try:
        packs = discover_packs(settings.extra_pack_sources, refresh)
    except AgentChecksError as exc:
        raise _fail(exc) from exc
    t = Table(title_justify="left")
    for col in ("pack", "checks", "enabled", "source"):
        t.add_column(col)
    for name, pack in sorted(packs.items()):
        t.add_row(
            name,
            str(len(pack.checks)),
            "yes" if name in settings.packs else "",
            escape(pack.source),
        )
    console.print(t)


@app.callback(invoke_without_command=True)
def _version(
    version: Annotated[bool, typer.Option("--version", help="Show version")] = False,
) -> None:
    if version:
        typer.echo(__version__)
        raise typer.Exit()
