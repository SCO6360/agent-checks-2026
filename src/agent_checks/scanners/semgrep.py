from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool


class SemgrepScanner(Scanner):
    """Semgrep CE with locally vendored rules only: no registry, no login, no telemetry."""

    name = "semgrep"
    executable = "semgrep"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        if ctx.rules_dir is None or not (ctx.rules_dir / "semgrep").is_dir():
            return []
        targets = [str(f) for f in ctx.fileset.files]
        if not targets:
            return []
        out = run_tool(
            [
                "semgrep",
                "scan",
                "--json",
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                "--config",
                str(ctx.rules_dir / "semgrep"),
                *targets,
            ],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
        )
        data = parse_json(out) or {}
        findings = []
        for r in data.get("results", []):
            extra = r.get("extra", {})
            meta = extra.get("metadata", {}) or {}
            cat = meta.get("category", "other")
            findings.append(
                Finding(
                    rule_id=f"semgrep:{r['check_id'].rsplit('.', 1)[-1]}",
                    title=meta.get("title") or r["check_id"].rsplit(".", 1)[-1].replace("-", " "),
                    severity=Severity.parse(extra.get("severity", "warning")),
                    category=Category(cat)
                    if cat in Category._value2member_map_
                    else Category.OTHER,
                    source=self.name,
                    location=Location(
                        path=rel_path(ctx.fileset.root, r["path"]),
                        start_line=r.get("start", {}).get("line"),
                        end_line=r.get("end", {}).get("line"),
                    ),
                    message=extra.get("message", ""),
                    references=list(meta.get("references", [])),
                    confidence={"HIGH": 0.9, "MEDIUM": 0.7, "LOW": 0.4}.get(
                        str(meta.get("confidence", "MEDIUM")).upper(), 0.7
                    ),
                    snippet=(extra.get("lines") or "").strip()[:300] or None,
                )
            )
        return findings
