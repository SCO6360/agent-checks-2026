from __future__ import annotations

from typing import Any

from agent_checks.config import AnthropicSettings
from agent_checks.llm.base import LLMError, LLMProvider


class AnthropicProvider(LLMProvider):
    """Claude via the official SDK. The API key is read from the environment only."""

    id = "anthropic"
    is_remote = True

    def __init__(self, settings: AnthropicSettings) -> None:
        self.model = settings.model
        self._settings = settings
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is None:
            try:
                import anthropic  # noqa: PLC0415 - optional dependency
            except ImportError as exc:
                raise LLMError("Install the extra: uv sync --extra anthropic") from exc
            key = self._settings.api_key()
            if not key:
                raise LLMError(f"Set {self._settings.api_key_env} to use Claude")
            self._client = anthropic.Anthropic(api_key=key, timeout=self._settings.timeout_s)
        return self._client

    def healthcheck(self) -> tuple[bool, str]:
        try:
            self._get_client()
        except LLMError as exc:
            return False, str(exc)
        return True, "api key present"

    def complete(self, system: str, user: str) -> str:
        client = self._get_client()
        try:
            msg = client.messages.create(
                model=self.model,
                max_tokens=self._settings.max_tokens,
                temperature=0,
                system=system,
                messages=[{"role": "user", "content": user}],
            )
        except Exception as exc:  # SDK raises many types; surface them uniformly
            raise LLMError(f"anthropic: {exc}") from exc
        return "".join(getattr(b, "text", "") for b in msg.content)
