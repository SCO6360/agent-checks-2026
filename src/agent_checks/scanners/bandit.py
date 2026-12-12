from __future__ import annotations

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner, parse_json, rel_path, run_tool

_CONF = {"LOW": 0.4, "MEDIUM": 0.7, "HIGH": 0.9}

# Map Bandit test ids onto our categories so cross-tool dedupe lines up.
_CATEGORY_OVERRIDES = {
    "B105": Category.SECRETS,
    "B106": Category.SECRETS,
    "B107": Category.SECRETS,
    "B110": Category.SWE,
    "B112": Category.SWE,
    "B113": Category.SWE,
    "B501": Category.CONFIG,
    "B502": Category.CONFIG,
    "B503": Category.CONFIG,
    "B504": Category.CONFIG,
    "B201": Category.CONFIG,
    "B104": Category.CONFIG,
    "B303": Category.CRYPTO,
    "B304": Category.CRYPTO,
    "B305": Category.CRYPTO,
    "B311": Category.CRYPTO,
    "B324": Category.CRYPTO,
    "B413": Category.CRYPTO,
}


def _is_test_file(path: str) -> bool:
    p = path.replace("\\", "/")
    name = p.rsplit("/", 1)[-1]
    return "/tests/" in f"/{p}" or name.startswith("test_") or name.endswith("_test.py")


def _category(test_id: str) -> Category:
    if test_id in _CATEGORY_OVERRIDES:
        return _CATEGORY_OVERRIDES[test_id]
    if test_id.startswith(("B3", "B6", "B7")):  # blacklisted calls, injection, XSS
        return Category.INJECTION
    if test_id.startswith("B4"):  # blacklisted imports: informational
        return Category.OTHER
    return Category.OTHER


class BanditScanner(Scanner):
    name = "bandit"
    executable = "bandit"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        py_files = [str(f) for f in ctx.fileset.files if f.suffix == ".py"]
        if not py_files:
            return []
        out = run_tool(
            ["bandit", "-f", "json", "-q", *py_files],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
        )
        data = parse_json(out) or {}
        findings = []
        for r in data.get("results", []):
            if r["test_id"] == "B101" and _is_test_file(r["filename"]):
                continue  # asserts are how tests work
            cwe = r.get("issue_cwe", {}) or {}
            refs = [r["more_info"]] if r.get("more_info") else []
            if cwe.get("link"):
                refs.append(cwe["link"])
            findings.append(
                Finding(
                    rule_id=f"bandit:{r['test_id']}",
                    title=(
                        r.get("issue_text", "")
                        if r.get("test_name") in {None, "blacklist"}
                        else r["test_name"].replace("_", " ")
                    )[:120],
                    severity=Severity.parse(r.get("issue_severity", "low")),
                    category=_category(r["test_id"]),
                    source=self.name,
                    location=Location(
                        path=rel_path(ctx.fileset.root, r["filename"]),
                        start_line=r.get("line_number"),
                        end_line=(r.get("line_range") or [None])[-1],
                    ),
                    message=r.get("issue_text", ""),
                    references=refs,
                    confidence=_CONF.get(r.get("issue_confidence", "MEDIUM"), 0.6),
                    snippet=(r.get("code") or "").strip()[:300] or None,
                )
            )
        return findings
