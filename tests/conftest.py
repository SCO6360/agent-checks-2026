from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from agent_checks.config import Settings
from agent_checks.llm.base import LLMProvider

FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable_repo"


@pytest.fixture
def vuln_repo(tmp_path: Path) -> Path:
    """Copy of the fixture outside any git repo, so discovery scans it as a plain dir."""
    dest = tmp_path / "repo"
    shutil.copytree(FIXTURE, dest)
    return dest


@pytest.fixture
def settings() -> Settings:
    s = Settings()
    s.scan.mode = "all"
    s.scan.scanners = ["builtin"]
    return s


class FakeProvider(LLMProvider):
    def __init__(self, response: str, remote: bool = False) -> None:
        self.id = "fake"
        self.model = "fake-1"
        self.is_remote = remote
        self.response = response
        self.prompts: list[str] = []

    def complete(self, system: str, user: str) -> str:
        self.prompts.append(user)
        return self.response

    def healthcheck(self) -> tuple[bool, str]:
        return True, "ok"
