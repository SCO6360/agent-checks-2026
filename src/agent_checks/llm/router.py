"""Pick the first healthy provider in the fallback chain that policy allows."""

from __future__ import annotations

from dataclasses import dataclass, field

from agent_checks.config import LLMSettings
from agent_checks.errors import ConfigError, RemoteNotAllowedError
from agent_checks.llm.anthropic import AnthropicProvider
from agent_checks.llm.base import LLMProvider
from agent_checks.llm.ollama import OllamaProvider


def build_provider(spec: str, settings: LLMSettings) -> LLMProvider:
    kind, _, name = spec.partition(":")
    if kind == "ollama":
        name = name or "local"
        if name not in settings.ollama:
            raise ConfigError(f"No [llm.ollama.{name}] endpoint configured")
        return OllamaProvider(name, settings.ollama[name])
    if kind in {"anthropic", "claude"}:
        return AnthropicProvider(settings.anthropic)
    raise ConfigError(f"Unknown provider '{spec}' (use ollama:<name>, anthropic or none)")


@dataclass
class Selection:
    provider: LLMProvider | None
    notes: list[str] = field(default_factory=list)


def select_provider(
    settings: LLMSettings, allow_remote: bool, explicit: str | None = None
) -> Selection:
    if explicit == "none":
        return Selection(None, ["LLM disabled"])
    chain = [explicit] if explicit else settings.chain
    notes: list[str] = []
    for spec in chain:
        provider = build_provider(spec, settings)
        if provider.is_remote and not allow_remote:
            msg = f"{provider.label}: skipped - remote provider needs --allow-remote"
            if explicit:
                raise RemoteNotAllowedError(msg)
            notes.append(msg)
            continue
        ok, detail = provider.healthcheck()
        if ok:
            return Selection(provider, notes)
        notes.append(f"{provider.label}: {detail}")
    notes.append("No LLM available - running deterministic scanners only")
    return Selection(None, notes)
