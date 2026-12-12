"""Configuration: TOML file (no secrets) + environment variables (secrets only)."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError

from agent_checks.errors import ConfigError
from agent_checks.models import Severity

CONFIG_FILENAMES = ("agent-checks.toml", ".agent-checks.toml")
USER_CONFIG = Path.home() / ".config" / "agent-checks" / "config.toml"


class OllamaEndpoint(BaseModel):
    url: str = "http://localhost:11434"
    model: str = "qwen2.5-coder:7b"
    # A localhost endpoint keeps code on this machine; anything else is "remote" and
    # requires --allow-remote, even inside your own LAN, so the choice is always explicit.
    remote: bool | None = None
    timeout_s: float = 180.0
    num_ctx: int = 16384

    @property
    def is_remote(self) -> bool:
        if self.remote is not None:
            return self.remote
        host = self.url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        return host not in {"localhost", "127.0.0.1", "::1"}


class AnthropicSettings(BaseModel):
    model: str = "claude-sonnet-5-5"
    max_tokens: int = 4096
    api_key_env: str = "ANTHROPIC_API_KEY"
    timeout_s: float = 120.0

    def api_key(self) -> str | None:
        return os.environ.get(self.api_key_env)


class LLMSettings(BaseModel):
    # Ordered fallback chain, e.g. ["ollama:local", "ollama:proxmox-gpu", "anthropic"].
    chain: list[str] = Field(default_factory=lambda: ["ollama:local"])
    ollama: dict[str, OllamaEndpoint] = Field(default_factory=lambda: {"local": OllamaEndpoint()})
    anthropic: AnthropicSettings = Field(default_factory=AnthropicSettings)
    max_file_bytes: int = 60_000
    max_files: int = 200
    concurrency: int = 2
    triage_scanner_findings: bool = True
    redact_secrets: bool = True


class ScanSettings(BaseModel):
    mode: Literal["diff", "all"] = "diff"
    base_ref: str = "main"
    exclude: list[str] = Field(
        default_factory=lambda: [
            "node_modules/**",
            ".venv/**",
            "venv/**",
            "dist/**",
            "build/**",
            "**/*.min.js",
            "**/vendor/**",
        ]
    )
    max_file_bytes: int = 1_000_000
    scanners: list[str] = Field(
        default_factory=lambda: [
            "builtin",
            "bandit",
            "semgrep",
            "gitleaks",
            "detect-secrets",
            "pip-audit",
            "osv-scanner",
            "checkov",
            "hadolint",
        ]
    )
    scanner_timeout_s: float = 300.0
    offline: bool = False


class PolicySettings(BaseModel):
    fail_on: Severity = Severity.HIGH
    min_confidence: float = 0.3
    baseline_file: str = ".agent-checks/baseline.json"


class Settings(BaseModel):
    scan: ScanSettings = Field(default_factory=ScanSettings)
    llm: LLMSettings = Field(default_factory=LLMSettings)
    policy: PolicySettings = Field(default_factory=PolicySettings)
    packs: list[str] = Field(
        default_factory=lambda: ["swe-basics", "owasp-top10", "owasp-llm-top10", "agentic"]
    )
    # Extra pack directories or git URLs (e.g. your own principles repo).
    extra_pack_sources: list[str] = Field(default_factory=list)
    services_file: str | None = None


class Service(BaseModel):
    name: str
    host: str | None = None
    ip: str | None = None
    ports: list[int] = Field(default_factory=list)
    exposure: Literal["internal", "public", "vpn"] = "internal"
    notes: str = ""


def find_config(repo_root: Path, explicit: Path | None = None) -> Path | None:
    if explicit:
        if not explicit.is_file():
            raise ConfigError(f"Config file not found: {explicit}")
        return explicit
    for name in CONFIG_FILENAMES:
        candidate = repo_root / name
        if candidate.is_file():
            return candidate
    return USER_CONFIG if USER_CONFIG.is_file() else None


def load_settings(repo_root: Path, explicit: Path | None = None) -> Settings:
    path = find_config(repo_root, explicit)
    if path is None:
        return Settings()
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        return Settings.model_validate(data)
    except (tomllib.TOMLDecodeError, ValidationError) as exc:
        raise ConfigError(f"Invalid config {path}: {exc}") from exc


def load_services(path: Path | None) -> list[Service]:
    if path is None or not path.is_file():
        return []
    raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    try:
        return [Service.model_validate(item) for item in raw.get("services", [])]
    except ValidationError as exc:
        raise ConfigError(f"Invalid services file {path}: {exc}") from exc
