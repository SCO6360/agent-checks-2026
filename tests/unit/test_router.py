import pytest

from agent_checks.config import LLMSettings, OllamaEndpoint
from agent_checks.errors import RemoteNotAllowedError
from agent_checks.llm import select_provider


def test_remote_detection() -> None:
    assert not OllamaEndpoint(url="http://localhost:11434").is_remote
    assert OllamaEndpoint(url="http://10.0.0.5:11434").is_remote
    assert not OllamaEndpoint(url="http://10.0.0.5:11434", remote=False).is_remote


def test_explicit_remote_requires_flag() -> None:
    with pytest.raises(RemoteNotAllowedError):
        select_provider(LLMSettings(), allow_remote=False, explicit="anthropic")


def test_chain_skips_remote_and_falls_back_to_none() -> None:
    s = LLMSettings(
        chain=["ollama:lan"], ollama={"lan": OllamaEndpoint(url="http://192.168.1.9:11434")}
    )
    sel = select_provider(s, allow_remote=False)
    assert sel.provider is None and any("--allow-remote" in n for n in sel.notes)


def test_none() -> None:
    assert select_provider(LLMSettings(), allow_remote=True, explicit="none").provider is None
