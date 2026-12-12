"""SARIF 2.1.0 output - loads in VS Code's SARIF viewer and GitHub code scanning."""

from __future__ import annotations

import json

from agent_checks import __version__
from agent_checks.models import ScanResult, Severity

_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(result: ScanResult) -> str:
    rules: dict[str, dict[str, object]] = {}
    results = []
    for f in result.findings:
        rules.setdefault(
            f.rule_id,
            {
                "id": f.rule_id,
                "shortDescription": {"text": f.title},
                "helpUri": f.references[0] if f.references else None,
                "properties": {"category": f.category.value, "source": f.source},
            },
        )
        region = {"startLine": f.location.start_line} if f.location.start_line else {}
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _LEVEL[f.severity],
                "message": {
                    "text": " ".join(x for x in (f.title, f.message, f.recommendation) if x)
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.location.path},
                            **({"region": region} if region else {}),
                        }
                    }
                ],
                "partialFingerprints": {"agentChecks/v1": f.fingerprint},
                "properties": {"severity": f.severity.value, "confidence": f.confidence},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-checks",
                        "version": __version__,
                        "rules": [
                            {k: v for k, v in r.items() if v is not None} for r in rules.values()
                        ],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)
