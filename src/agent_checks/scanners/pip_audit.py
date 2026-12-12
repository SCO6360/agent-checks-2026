from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, run_tool


class PipAuditScanner(Scanner):
    """Checks pinned Python requirements against the free PyPI/OSV advisory databases."""

    name = "pip-audit"
    executable = "pip-audit"
    needs_network = True

    def scan(self, ctx: ScanContext) -> list[Finding]:
        req_files = [
            f for f in ctx.fileset.files if f.name.startswith("requirements") and f.suffix == ".txt"
        ]
        findings: list[Finding] = []
        for req in req_files:
            out = run_tool(
                [
                    "pip-audit",
                    "-r",
                    str(req),
                    "-f",
                    "json",
                    "--progress-spinner",
                    "off",
                    "--disable-pip",
                    "--no-deps",
                ],
                cwd=ctx.fileset.root,
                timeout_s=ctx.timeout_s,
            )
            data = parse_json(out) or {}
            for dep in data.get("dependencies", []):
                for vuln in dep.get("vulns", []):
                    fixes = ", ".join(vuln.get("fix_versions", [])) or "none published"
                    findings.append(
                        Finding(
                            rule_id=f"pip-audit:{vuln['id']}",
                            title=f"Vulnerable dependency {dep['name']}=={dep.get('version')}",
                            severity=Severity.HIGH,
                            category=Category.DEPENDENCY,
                            source=self.name,
                            location=Location(path=str(req).replace("\\", "/")),
                            message=(vuln.get("description") or "")[:500],
                            recommendation=f"Upgrade {dep['name']} (fixed in: {fixes}).",
                            references=[f"https://osv.dev/vulnerability/{vuln['id']}"],
                            confidence=0.95,
                        )
                    )
        return findings
