from pathlib import Path

import pytest

from agent_checks.errors import ConfigError
from agent_checks.packs import load_packs
from agent_checks.packs.loader import discover_packs


def test_builtin_packs_load() -> None:
    packs = discover_packs()
    assert {"swe-basics", "owasp-top10", "owasp-llm-top10", "agentic"} <= set(packs)
    assert len(packs["owasp-llm-top10"].checks) == 10


def test_extra_source_is_auto_enabled(tmp_path: Path) -> None:
    d = tmp_path / "mine" / "principles"
    d.mkdir(parents=True)
    (d / "checks.yaml").write_text(
        "name: my-principles\nchecks:\n  - id: P1\n    title: Least privilege\n"
    )
    names = [p.name for p in load_packs(["agentic"], [str(tmp_path / "mine")])]
    assert names == ["agentic", "my-principles"]


def test_unknown_pack() -> None:
    with pytest.raises(ConfigError):
        load_packs(["nope"])
