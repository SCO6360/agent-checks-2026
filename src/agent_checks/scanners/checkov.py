from __future__ import annotations

from typing import Any

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool

IAC_HINTS = (".tf", ".yaml", ".yml", ".json", "dockerfile")


class CheckovScanner(Scanner):
    """IaC misconfiguration: Terraform, Kubernetes, Docker, compose, Ansible, GH Actions."""

    name = "checkov"
    executable = "checkov"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        if not any(
            f.suffix.lower() in IAC_HINTS or f.name.lower().startswith("dockerfile")
            for f in ctx.fileset.files
        ):
            return []
        out = run_tool(
            [
                "checkov",
                "-d",
                str(ctx.fileset.root),
                "-o",
                "json",
                "--quiet",
                "--compact",
                "--skip-download",
                "--soft-fail",
            ],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
        )
        data = parse_json(out)
        reports: list[dict[str, Any]] = data if isinstance(data, list) else [data or {}]
        wanted = {str(f).replace("\\", "/") for f in ctx.fileset.files}
        findings = []
        for report in reports:
            for r in (report.get("results") or {}).get("failed_checks", []):
                path = rel_path(ctx.fileset.root, r.get("file_path", "").lstrip("/"))
                if path not in wanted:
                    continue
                lines = r.get("file_line_range") or [None, None]
                findings.append(
                    Finding(
                        rule_id=f"checkov:{r['check_id']}",
                        title=r.get("check_name", r["check_id"]),
                        severity=Severity.parse(r.get("severity") or "medium"),
                        category=Category.CONFIG,
                        source=self.name,
                        location=Location(path=path, start_line=lines[0], end_line=lines[-1]),
                        references=[r["guideline"]] if r.get("guideline") else [],
                        confidence=0.8,
                    )
                )
        return findings
