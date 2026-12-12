"""On-disk response cache: unchanged file + same checklist + same model = no new LLM call."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

DEFAULT_DIR = Path.home() / ".cache" / "agent-checks" / "llm"


class ResponseCache:
    def __init__(self, directory: Path = DEFAULT_DIR, enabled: bool = True) -> None:
        self.dir = directory
        self.enabled = enabled

    @staticmethod
    def key(*parts: str) -> str:
        h = hashlib.sha256()
        for p in parts:
            h.update(p.encode("utf-8", "replace"))
            h.update(b"\0")
        return h.hexdigest()

    def get(self, key: str) -> str | None:
        if not self.enabled:
            return None
        path = self.dir / key[:2] / f"{key}.json"
        if not path.is_file():
            return None
        try:
            return str(json.loads(path.read_text(encoding="utf-8"))["response"])
        except (OSError, ValueError, KeyError):
            return None

    def put(self, key: str, response: str) -> None:
        if not self.enabled:
            return
        path = self.dir / key[:2] / f"{key}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"response": response}), encoding="utf-8")
