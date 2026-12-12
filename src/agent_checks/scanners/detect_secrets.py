from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool


class DetectSecretsScanner(Scanner):
    name = "detect-secrets"
    executable = "detect-secrets"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        targets = [str(f) for f in ctx.fileset.files]
        if not targets:
            return []
        findings: list[Finding] = []
        # Chunk to stay under OS argument-length limits on large repos.
        for i in range(0, len(targets), 200):
            out = run_tool(
                ["detect-secrets", "scan", *targets[i : i + 200]],
                cwd=ctx.fileset.root,
                timeout_s=ctx.timeout_s,
                ok_codes=(0,),
            )
            data = parse_json(out) or {}
            for path, items in (data.get("results") or {}).items():
                for r in items:
                    keyword = r["type"] == "Secret Keyword"  # noisy heuristic plugin
                    findings.append(
                        Finding(
                            rule_id=f"detect-secrets:{r['type'].replace(' ', '-').lower()}",
                            title=f"Possible secret: {r['type']}",
                            severity=Severity.MEDIUM if keyword else Severity.HIGH,
                            category=Category.SECRETS,
                            source=self.name,
                            location=Location(
                                path=rel_path(ctx.fileset.root, path),
                                start_line=r.get("line_number"),
                                end_line=r.get("line_number"),
                            ),
                            recommendation="Move secrets to environment variables or a vault.",
                            confidence=0.4 if keyword else 0.7,
                        )
                    )
        return findings
