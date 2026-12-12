import json
from pathlib import Path

from agent_checks.config import LLMSettings
from agent_checks.llm.cache import ResponseCache
from agent_checks.llm.review import Reviewer
from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.packs import load_packs
from tests.conftest import FakeProvider


def test_review_parses_findings_and_triage(vuln_repo: Path, tmp_path: Path) -> None:
    scanner_hit = Finding(
        rule_id="x",
        title="x",
        severity=Severity.HIGH,
        category=Category.SECRETS,
        source="t",
        location=Location(path="agent.py", start_line=10),
    )
    resp = {
        "findings": [
            {
                "check_id": "LLM06",
                "title": "Agent runs shell",
                "severity": "HIGH",
                "line": 21,
                "explanation": "e",
                "recommendation": "r",
                "confidence": "0.9",
            }
        ],
        "triage": [{"ref": scanner_hit.fingerprint, "verdict": "true_positive", "reason": "r"}],
    }
    prov = FakeProvider("```json\n" + json.dumps(resp) + "\n```")
    reviewer = Reviewer(
        prov,
        LLMSettings(max_files=1),
        load_packs(["owasp-llm-top10"]),
        [],
        ResponseCache(tmp_path / "cache"),
    )
    out = reviewer.run(vuln_repo, [Path("agent.py")], [scanner_hit])
    assert out.findings[0].rule_id == "llm:LLM06"
    assert out.findings[0].category is Category.AGENTIC  # resolved from the pack
    assert scanner_hit.fingerprint in out.triage
    # secrets never reach the model
    assert "SuperSecretPassw0rd" not in prov.prompts[0]
    assert "<file>" in prov.prompts[0]

    # second run is served from cache
    out2 = reviewer.run(vuln_repo, [Path("agent.py")], [scanner_hit])
    assert out2.cache_hits == 1 and len(prov.prompts) == 1


def test_invalid_json_is_reported_not_raised(vuln_repo: Path, tmp_path: Path) -> None:
    prov = FakeProvider("not json")
    reviewer = Reviewer(prov, LLMSettings(), [], [], ResponseCache(tmp_path, enabled=False))
    out = reviewer.run(vuln_repo, [Path("clean.py")], [])
    assert out.errors and not out.findings and len(prov.prompts) == 2
