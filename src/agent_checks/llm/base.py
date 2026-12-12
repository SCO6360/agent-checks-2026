from __future__ import annotations

from abc import ABC, abstractmethod


class LLMError(Exception):
    pass


class LLMProvider(ABC):
    """Text-in/text-out. Providers get NO tools: the model can only return JSON we validate."""

    id: str
    model: str
    is_remote: bool

    @abstractmethod
    def complete(self, system: str, user: str) -> str: ...

    @abstractmethod
    def healthcheck(self) -> tuple[bool, str]: ...

    @property
    def label(self) -> str:
        return f"{self.id} ({self.model}{', remote' if self.is_remote else ', local'})"
