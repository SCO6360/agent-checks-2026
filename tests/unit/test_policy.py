from agent_checks.llm.review import Triage
from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.policy import apply_triage, dedupe, filter_findings, gate


def _f(rule: str, sev: Severity, line: int = 1, source: str = "x", conf: float = 0.8) -> Finding:
    return Finding(
        rule_id=rule,
        title=rule,
        severity=sev,
        category=Category.INJECTION,
        source=source,
        location=Location(path="a.py", start_line=line),
        confidence=conf,
    )


def test_dedupe_keeps_strongest() -> None:
    out = dedupe([_f("a", Severity.MEDIUM, source="bandit"), _f("b", Severity.HIGH, source="sg")])
    assert len(out) == 1 and out[0].severity is Severity.HIGH and "[also: a]" in out[0].message


def test_gate() -> None:
    assert gate([_f("a", Severity.MEDIUM)], Severity.HIGH) == 0
    assert gate([_f("a", Severity.HIGH)], Severity.HIGH) == 1
    assert gate([], Severity.LOW) == 0


def test_false_positive_downgrades_not_deletes() -> None:
    f = _f("a", Severity.CRITICAL, conf=0.9)
    out = apply_triage([f], {f.fingerprint: Triage(ref=f.fingerprint, verdict="false_positive")})
    assert len(out) == 1 and out[0].confidence < 0.9 and out[0].llm_note


def test_baseline_and_confidence_filter() -> None:
    a, b = _f("a", Severity.HIGH, line=1), _f("b", Severity.LOW, line=2, conf=0.1)
    assert filter_findings([a, b], {a.fingerprint}, 0.3) == []
