from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool

_SEV = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "info": Severity.LOW,
    "style": Severity.INFO,
}


class HadolintScanner(Scanner):
    name = "hadolint"
    executable = "hadolint"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        dockerfiles = [
            str(f)
            for f in ctx.fileset.files
            if f.name.lower().startswith("dockerfile") or f.suffix.lower() == ".dockerfile"
        ]
        if not dockerfiles:
            return []
        out = run_tool(
            ["hadolint", "-f", "json", "--no-fail", *dockerfiles],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
        )
        return [
            Finding(
                rule_id=f"hadolint:{r['code']}",
                title=r.get("message", r["code"])[:120],
                severity=_SEV.get(r.get("level", "warning"), Severity.MEDIUM),
                category=Category.CONFIG,
                source=self.name,
                location=Location(
                    path=rel_path(ctx.fileset.root, r["file"]),
                    start_line=r.get("line"),
                    end_line=r.get("line"),
                ),
                message=r.get("message", ""),
                references=[f"https://github.com/hadolint/hadolint/wiki/{r['code']}"]
                if str(r.get("code", "")).startswith("DL")
                else [],
                confidence=0.8,
            )
            for r in parse_json(out) or []
        ]
