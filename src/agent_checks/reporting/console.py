from __future__ import annotations

from collections import Counter

from rich.console import Console
from rich.markup import escape
from rich.table import Table

from agent_checks.models import ScanResult, Severity

STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def render(result: ScanResult, console: Console, verbose: bool = False) -> None:
    table = Table(title="Scanners", show_lines=False, title_justify="left")
    for col in ("scanner", "status", "findings", "time", "detail"):
        table.add_column(col)
    for s in result.scanners:
        status = (
            "[green]ran[/]" if s.ran else ("[yellow]skipped[/]" if s.available else "[dim]n/a[/]")
        )
        table.add_row(s.name, status, str(s.findings), f"{s.duration_s}s", escape(s.detail))
    console.print(table)

    if not result.findings:
        console.print("\n[bold green]No findings.[/]")
    else:
        ft = Table(title="Findings", show_lines=verbose, title_justify="left")
        for col in ("sev", "location", "title", "rule", "source"):
            ft.add_column(col, overflow="fold")
        for f in result.findings:
            loc = f.location.path + (f":{f.location.start_line}" if f.location.start_line else "")
            title = escape(f.title)
            if verbose:
                extra = " ".join(x for x in (f.message, f.recommendation) if x)
                if f.llm_note:
                    extra += f" [LLM: {f.llm_note}]"
                if extra:
                    title += f"\n[dim]{escape(extra)}[/]"
            ft.add_row(
                f"[{STYLE[f.severity]}]{f.severity.value}[/]",
                escape(loc),
                title,
                escape(f.rule_id),
                f.source,
            )
        console.print(ft)

    counts = Counter(f.severity for f in result.findings)
    summary = "  ".join(
        f"[{STYLE[s]}]{s.value}: {counts.get(s, 0)}[/]"
        for s in sorted(Severity, key=lambda s: -s.rank)
    )
    console.print(
        f"\n{summary}\n[dim]{result.files_scanned} files, LLM: "
        f"{escape(result.llm_provider or 'disabled')}, {result.duration_s}s[/]"
    )
