from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool


def _severity(vuln: dict[str, object]) -> Severity:
    db = vuln.get("database_specific")
    if isinstance(db, dict) and isinstance(db.get("severity"), str):
        try:
            return Severity.parse(db["severity"])
        except ValueError:
            pass
    return Severity.HIGH


class OsvScanner(Scanner):
    """Google osv-scanner: lockfiles for npm, pip, go, cargo, maven, etc. Free, no account."""

    name = "osv-scanner"
    executable = "osv-scanner"
    needs_network = True

    def scan(self, ctx: ScanContext) -> list[Finding]:
        out = run_tool(
            ["osv-scanner", "--format", "json", "-r", str(ctx.fileset.root)],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
            ok_codes=(0, 1, 128),
        )
        data = parse_json(out) or {}
        findings: list[Finding] = []
        for result in data.get("results", []):
            path = rel_path(ctx.fileset.root, result.get("source", {}).get("path", ""))
            for pkg in result.get("packages", []):
                info = pkg.get("package", {})
                for vuln in pkg.get("vulnerabilities", []):
                    findings.append(
                        Finding(
                            rule_id=f"osv:{vuln['id']}",
                            title=f"Vulnerable dependency {info.get('name')}@{info.get('version')}",
                            severity=_severity(vuln),
                            category=Category.DEPENDENCY,
                            source=self.name,
                            location=Location(path=path),
                            message=(vuln.get("summary") or "")[:500],
                            recommendation="Upgrade to a fixed version.",
                            references=[f"https://osv.dev/vulnerability/{vuln['id']}"],
                            confidence=0.95,
                        )
                    )
        return findings
