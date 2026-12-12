from __future__ import annotations

import tempfile
from pathlib import Path

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool


class GitleaksScanner(Scanner):
    name = "gitleaks"
    executable = "gitleaks"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "gitleaks.json"
            run_tool(
                [
                    "gitleaks",
                    "dir",
                    str(ctx.fileset.root),
                    "--no-banner",
                    "--redact",
                    "--report-format",
                    "json",
                    "--report-path",
                    str(report),
                    "--exit-code",
                    "0",
                ],
                cwd=ctx.fileset.root,
                timeout_s=ctx.timeout_s,
            )
            data = parse_json(report.read_text(encoding="utf-8")) if report.exists() else []
        wanted = {str(f).replace("\\", "/") for f in ctx.fileset.files}
        findings = []
        for r in data or []:
            path = rel_path(ctx.fileset.root, r.get("File", ""))
            if path not in wanted:
                continue
            findings.append(
                Finding(
                    rule_id=f"gitleaks:{r.get('RuleID', 'secret')}",
                    title=f"Secret detected: {r.get('Description', r.get('RuleID', 'secret'))}",
                    severity=Severity.CRITICAL,
                    category=Category.SECRETS,
                    source=self.name,
                    location=Location(
                        path=path, start_line=r.get("StartLine"), end_line=r.get("EndLine")
                    ),
                    message="Gitleaks matched a secret pattern (value redacted).",
                    recommendation="Remove the secret, rotate it, and purge it from git history.",
                    confidence=0.85,
                )
            )
        return findings
