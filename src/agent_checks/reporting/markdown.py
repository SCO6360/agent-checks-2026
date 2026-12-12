from __future__ import annotations

from collections import Counter

from agent_checks.models import ScanResult, Severity


def to_markdown(result: ScanResult) -> str:
    counts = Counter(f.severity for f in result.findings)
    lines = [
        "# agent-checks report",
        "",
        f"- Files scanned: {result.files_scanned}",
        f"- LLM: {result.llm_provider or 'disabled'}",
        f"- Duration: {result.duration_s}s",
        "- Findings: "
        + ", ".join(
            f"{s.value} {counts.get(s, 0)}" for s in sorted(Severity, key=lambda s: -s.rank)
        ),
        "",
        "| Severity | Rule | Location | Title | Source |",
        "|---|---|---|---|---|",
    ]
    for f in result.findings:
        loc = f.location.path + (f":{f.location.start_line}" if f.location.start_line else "")
        title = f.title.replace("|", "\\|")
        lines.append(f"| {f.severity.value} | `{f.rule_id}` | `{loc}` | {title} | {f.source} |")
    details = [f for f in result.findings if f.message or f.recommendation or f.llm_note]
    if details:
        lines += ["", "## Details", ""]
        for f in details:
            lines.append(f"### {f.severity.value.upper()} - {f.title}")
            lines.append(f"`{f.location.path}:{f.location.start_line or ''}` ({f.rule_id})")
            lines += [
                x
                for x in (
                    f.message,
                    f.recommendation and f"**Fix:** {f.recommendation}",
                    f.llm_note and f"_LLM triage: {f.llm_note}_",
                )
                if x
            ]
            lines.append("")
    return "\n".join(lines) + "\n"
