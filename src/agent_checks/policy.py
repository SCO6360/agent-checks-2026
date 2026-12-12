"""Dedupe, apply LLM triage, baseline suppression and the severity gate."""

from __future__ import annotations

import json
from pathlib import Path

from agent_checks.llm.review import Triage
from agent_checks.models import Finding, Severity


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse findings on the same line + category from different tools; keep the strongest."""
    best: dict[tuple[str, int, str], Finding] = {}
    for f in findings:
        key = (f.location.path, f.location.start_line or 0, f.category.value)
        cur = best.get(key)
        if cur is None:
            best[key] = f
            continue
        stronger = (f.severity.rank, f.confidence) > (cur.severity.rank, cur.confidence)
        keep, other = (f, cur) if stronger else (cur, f)
        if other.rule_id not in keep.message:
            keep = keep.model_copy(
                update={"message": (keep.message + f" [also: {other.rule_id}]").strip()}
            )
        best[key] = keep
    return list(best.values())


def apply_triage(findings: list[Finding], triage: dict[str, Triage]) -> list[Finding]:
    out = []
    for f in findings:
        t = triage.get(f.fingerprint)
        if t is None:
            out.append(f)
            continue
        if t.verdict == "false_positive":
            # Never let a model silently drop a hard secret/dependency hit: downgrade instead.
            conf = max(0.1, f.confidence - 0.5)
        elif t.verdict == "true_positive":
            conf = min(1.0, f.confidence + 0.2)
        else:
            conf = f.confidence
        out.append(
            f.model_copy(update={"confidence": conf, "llm_note": f"{t.verdict}: {t.reason}"})
        )
    return out


def load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    data = json.loads(path.read_text(encoding="utf-8"))
    return set(data.get("fingerprints", []))


def write_baseline(path: Path, findings: list[Finding]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    entries = sorted({f.fingerprint for f in findings})
    path.write_text(json.dumps({"fingerprints": entries}, indent=2) + "\n", encoding="utf-8")


def filter_findings(
    findings: list[Finding], baseline: set[str], min_confidence: float
) -> list[Finding]:
    kept = [f for f in findings if f.fingerprint not in baseline and f.confidence >= min_confidence]
    return sorted(
        kept,
        key=lambda f: (-f.severity.rank, f.location.path, f.location.start_line or 0),
    )


def gate(findings: list[Finding], fail_on: Severity) -> int:
    """Exit code: 0 clean, 1 findings at/above threshold."""
    return 1 if any(f.severity.rank >= fail_on.rank for f in findings) else 0
