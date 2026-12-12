"""Core data model shared by scanners, the LLM layer, policy and reporters."""

from __future__ import annotations

import hashlib
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str) -> Severity:
        normalized = value.strip().lower()
        aliases = {"warning": "medium", "error": "high", "note": "low", "moderate": "medium"}
        return cls(aliases.get(normalized, normalized))


_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Category(StrEnum):
    SECRETS = "secrets"
    INJECTION = "injection"
    DEPENDENCY = "dependency"
    CONFIG = "config"
    AGENTIC = "agentic"
    LLM = "llm"
    SWE = "swe"
    CRYPTO = "crypto"
    OTHER = "other"


class Location(BaseModel):
    path: str
    start_line: int | None = None
    end_line: int | None = None


class Finding(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    category: Category = Category.OTHER
    source: str = Field(description="Scanner or provider that produced the finding")
    location: Location
    message: str = ""
    recommendation: str = ""
    references: list[str] = Field(default_factory=list)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    snippet: str | None = None
    llm_note: str | None = None

    line_hash: str | None = Field(
        default=None, description="Hash of the flagged source line; keeps baselines stable"
    )

    @property
    def fingerprint(self) -> str:
        """Stable id for dedupe and baselines: survives the line moving, not the line changing."""
        anchor = self.line_hash or str(self.location.start_line or 0)
        key = f"{self.rule_id}|{self.location.path}|{anchor}"
        return hashlib.sha256(key.encode()).hexdigest()[:16]


class ScannerStatus(BaseModel):
    name: str
    available: bool
    ran: bool = False
    detail: str = ""
    duration_s: float = 0.0
    findings: int = 0


class ScanResult(BaseModel):
    root: Path
    files_scanned: int
    findings: list[Finding]
    scanners: list[ScannerStatus]
    llm_provider: str | None = None
    duration_s: float = 0.0
