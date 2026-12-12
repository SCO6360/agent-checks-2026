from pathlib import Path

from agent_checks.discovery import discover
from agent_checks.scanners.base import ScanContext
from agent_checks.scanners.builtin import BuiltinScanner


def _scan(root: Path, hosts: list[str] | None = None) -> dict[str, list[int]]:
    ctx = ScanContext(fileset=discover(root, mode="all"), extra={"internal_hosts": hosts or []})
    out: dict[str, list[int]] = {}
    for f in BuiltinScanner().scan(ctx):
        out.setdefault(f.rule_id, []).append(f.location.start_line or 0)
    return out


def test_detects_planted_issues(vuln_repo: Path) -> None:
    hits = _scan(vuln_repo)
    for rule in (
        "AC-SEC-003",
        "AC-AI-010",
        "AC-INJ-001",
        "AC-INJ-002",
        "AC-NET-001",
        "AC-DES-001",
        "AC-SWE-001",
        "AC-SWE-002",
        "AC-CFG-003",
        "AC-AI-003",
    ):
        assert rule in hits, f"{rule} not detected: {hits}"


def test_llm_output_to_exec_is_critical(vuln_repo: Path) -> None:
    ctx = ScanContext(fileset=discover(vuln_repo, mode="all"))
    crit = [f for f in BuiltinScanner().scan(ctx) if f.rule_id == "AC-AI-010"]
    assert crit and all(f.severity.value == "critical" for f in crit)
    assert {f.location.start_line for f in crit} >= {21, 22}


def test_clean_file_has_no_findings(vuln_repo: Path) -> None:
    ctx = ScanContext(fileset=discover(vuln_repo, mode="all"))
    assert not [f for f in BuiltinScanner().scan(ctx) if f.location.path == "clean.py"]


def test_inline_ignore(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text('password = "hunter2hunter2"  # agent-checks: ignore\n')
    assert _scan(tmp_path) == {}


def test_inventory_hosts(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text('URL = "http://db.lan:5432"\n')
    assert "AC-INV-001" in _scan(tmp_path, hosts=["db.lan"])
