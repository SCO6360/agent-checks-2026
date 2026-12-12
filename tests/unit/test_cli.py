import json
from pathlib import Path

from typer.testing import CliRunner

from agent_checks.cli import app

runner = CliRunner()


def test_scan_fails_on_vulnerable_repo(vuln_repo: Path) -> None:
    res = runner.invoke(
        app,
        ["scan", str(vuln_repo), "--all", "--no-llm", "--scanner", "builtin", "--format", "json"],
    )
    assert res.exit_code == 1, res.output
    data = json.loads(res.stdout)
    assert any(f["severity"] == "critical" for f in data["findings"])


def test_sarif_output(vuln_repo: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.sarif"
    runner.invoke(
        app,
        [
            "scan",
            str(vuln_repo),
            "--all",
            "--no-llm",
            "--scanner",
            "builtin",
            "-f",
            "sarif",
            "-o",
            str(out),
        ],
    )
    doc = json.loads(out.read_text())
    assert doc["version"] == "2.1.0" and doc["runs"][0]["results"]


def test_clean_dir_passes(tmp_path: Path) -> None:
    (tmp_path / "ok.py").write_text("x = 1\n")
    res = runner.invoke(app, ["scan", str(tmp_path), "--all", "--no-llm", "--scanner", "builtin"])
    assert res.exit_code == 0, res.output


def test_remote_provider_refused_without_flag(tmp_path: Path) -> None:
    res = runner.invoke(app, ["scan", str(tmp_path), "--provider", "anthropic"])
    assert res.exit_code == 2
