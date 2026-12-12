from __future__ import annotations

import httpx

from agent_checks.config import OllamaEndpoint
from agent_checks.llm.base import LLMError, LLMProvider


class OllamaProvider(LLMProvider):
    def __init__(self, name: str, endpoint: OllamaEndpoint) -> None:
        self.id = f"ollama:{name}"
        self.model = endpoint.model
        self.is_remote = endpoint.is_remote
        self._ep = endpoint
        self._client = httpx.Client(base_url=endpoint.url.rstrip("/"), timeout=endpoint.timeout_s)

    def healthcheck(self) -> tuple[bool, str]:
        try:
            resp = self._client.get("/api/tags", timeout=5)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            return False, f"unreachable: {exc.__class__.__name__}"
        models = {m.get("name", "") for m in resp.json().get("models", [])}
        wanted = self.model if ":" in self.model else f"{self.model}:latest"
        if wanted not in models and self.model not in models:
            return False, f"model '{self.model}' not pulled (run: ollama pull {self.model})"
        return True, "ok"

    def complete(self, system: str, user: str) -> str:
        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {"temperature": 0, "num_ctx": self._ep.num_ctx},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        try:
            resp = self._client.post("/api/chat", json=payload)
            resp.raise_for_status()
        except httpx.HTTPError as exc:
            raise LLMError(f"{self.id}: {exc}") from exc
        content = resp.json().get("message", {}).get("content", "")
        return str(content)
