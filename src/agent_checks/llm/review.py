"""LLM review pass: per-file checklist review + triage of scanner findings, in parallel."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from agent_checks.config import LLMSettings, Service
from agent_checks.llm.base import LLMError, LLMProvider
from agent_checks.llm.cache import ResponseCache
from agent_checks.llm.prompts import PROMPT_VERSION, SYSTEM_PROMPT, build_user_prompt
from agent_checks.llm.redact import redact
from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.packs import Pack

REVIEWABLE_EXT = {
    ".py",
    ".js",
    ".mjs",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rb",
    ".java",
    ".kt",
    ".cs",
    ".php",
    ".rs",
    ".sh",
    ".bash",
    ".ps1",
    ".yml",
    ".yaml",
    ".toml",
    ".tf",
    ".json",
    ".ini",
    ".conf",
    ".sql",
    ".html",
    ".vue",
    ".svelte",
}
SKIP_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
}
AGENT_HINT = re.compile(
    r"anthropic|openai|ollama|langchain|llama_index|tool_use|function_call"
    r"|system_prompt|mcp|agent",
    re.IGNORECASE,
)


class LLMFinding(BaseModel):
    check_id: str = "LLM"
    title: str
    severity: Severity = Severity.MEDIUM
    line: int | None = None
    explanation: str = ""
    recommendation: str = ""
    confidence: float = Field(default=0.5, ge=0, le=1)

    @field_validator("severity", mode="before")
    @classmethod
    def _sev(cls, v: object) -> Severity:
        try:
            return Severity.parse(str(v))
        except ValueError:
            return Severity.MEDIUM

    @field_validator("confidence", mode="before")
    @classmethod
    def _conf(cls, v: object) -> float:
        try:
            return min(max(float(str(v)), 0.0), 1.0)
        except ValueError:
            return 0.5


class Triage(BaseModel):
    ref: str
    verdict: Literal["true_positive", "false_positive", "uncertain"] = "uncertain"
    reason: str = ""


class ReviewResponse(BaseModel):
    findings: list[LLMFinding] = Field(default_factory=list)
    triage: list[Triage] = Field(default_factory=list)


@dataclass
class ReviewOutcome:
    findings: list[Finding] = field(default_factory=list)
    triage: dict[str, Triage] = field(default_factory=dict)
    files_reviewed: int = 0
    cache_hits: int = 0
    errors: list[str] = field(default_factory=list)


def _extract_json(text: str) -> str:
    start, end = text.find("{"), text.rfind("}")
    return text[start : end + 1] if start != -1 and end > start else text


def _chunks(text: str, max_bytes: int) -> list[tuple[int, str]]:
    if len(text.encode()) <= max_bytes:
        return [(1, text)]
    out: list[tuple[int, str]] = []
    lines = text.splitlines()
    buf: list[str] = []
    size, start = 0, 1
    for i, line in enumerate(lines, start=1):
        n = len(line.encode()) + 1
        if buf and size + n > max_bytes:
            out.append((start, "\n".join(buf)))
            buf, size, start = [], 0, i
        buf.append(line)
        size += n
    if buf:
        out.append((start, "\n".join(buf)))
    return out


def select_files(
    root: Path, files: list[Path], scanner_findings: list[Finding], limit: int
) -> list[Path]:
    """Prioritise files with scanner hits and agent/LLM code, then the rest."""
    flagged = {f.location.path for f in scanner_findings}
    scored: list[tuple[int, str, Path]] = []
    for rel in files:
        if rel.suffix.lower() not in REVIEWABLE_EXT and not rel.name.lower().startswith(
            ("dockerfile", ".env")
        ):
            continue
        if rel.name in SKIP_NAMES:
            continue
        rel_s = str(rel).replace("\\", "/")
        score = 0
        if rel_s in flagged:
            score += 2
        try:
            head = (root / rel).read_text(encoding="utf-8", errors="replace")[:20000]
        except OSError:
            continue
        if AGENT_HINT.search(head):
            score += 1
        scored.append((-score, rel_s, rel))
    scored.sort()
    return [rel for _, _, rel in scored[:limit]]


class Reviewer:
    def __init__(
        self,
        provider: LLMProvider,
        settings: LLMSettings,
        packs: list[Pack],
        services: list[Service],
        cache: ResponseCache,
    ) -> None:
        self.provider = provider
        self.settings = settings
        self.packs = packs
        self.services = services
        self.cache = cache
        self._pack_sig = "|".join(f"{p.name}@{p.version}" for p in packs)

    def _call(self, user: str) -> tuple[ReviewResponse, bool]:
        key = ResponseCache.key(
            PROMPT_VERSION, self.provider.id, self.provider.model, self._pack_sig, user
        )
        cached = self.cache.get(key)
        if cached is not None:
            return ReviewResponse.model_validate_json(cached), True
        last_err: Exception | None = None
        for _attempt in range(2):  # one retry on malformed output
            raw = self.provider.complete(SYSTEM_PROMPT, user)
            try:
                parsed = ReviewResponse.model_validate(json.loads(_extract_json(raw)))
            except (ValueError, ValidationError) as exc:
                last_err = exc
                continue
            self.cache.put(key, parsed.model_dump_json())
            return parsed, False
        raise LLMError(f"invalid JSON from model: {last_err}")

    def _review_file(
        self, root: Path, rel: Path, file_findings: list[Finding]
    ) -> tuple[list[Finding], list[Triage], int, list[str]]:
        rel_s = str(rel).replace("\\", "/")
        text = (root / rel).read_text(encoding="utf-8", errors="replace")
        if self.settings.redact_secrets or self.provider.is_remote:
            text = redact(text)
        findings: list[Finding] = []
        triage: list[Triage] = []
        hits = 0
        errors: list[str] = []
        for start, chunk in _chunks(text, self.settings.max_file_bytes):
            end = start + chunk.count("\n")
            in_chunk = [
                f
                for f in file_findings
                if f.location.start_line is None or start <= f.location.start_line <= end
            ]
            user = build_user_prompt(rel_s, chunk, start, self.packs, in_chunk, self.services)
            try:
                resp, cached = self._call(user)
            except LLMError as exc:
                errors.append(f"{rel_s}: {exc}")
                continue
            hits += int(cached)
            triage.extend(resp.triage)
            for lf in resp.findings:
                findings.append(
                    Finding(
                        rule_id=f"llm:{lf.check_id}",
                        title=lf.title,
                        severity=lf.severity,
                        category=_category_for(lf.check_id, self.packs),
                        source=self.provider.id,
                        location=Location(path=rel_s, start_line=lf.line, end_line=lf.line),
                        message=lf.explanation,
                        recommendation=lf.recommendation,
                        confidence=lf.confidence,
                    )
                )
        return findings, triage, hits, errors

    def run(self, root: Path, files: list[Path], scanner_findings: list[Finding]) -> ReviewOutcome:
        targets = select_files(root, files, scanner_findings, self.settings.max_files)
        by_file: dict[str, list[Finding]] = defaultdict(list)
        for f in scanner_findings:
            by_file[f.location.path].append(f)
        outcome = ReviewOutcome(files_reviewed=len(targets))
        with ThreadPoolExecutor(max_workers=max(1, self.settings.concurrency)) as pool:
            futures = [
                pool.submit(
                    self._review_file,
                    root,
                    rel,
                    by_file.get(str(rel).replace("\\", "/"), [])
                    if self.settings.triage_scanner_findings
                    else [],
                )
                for rel in targets
            ]
            for fut in futures:
                found, triage, hits, errors = fut.result()
                outcome.findings.extend(found)
                outcome.triage.update({t.ref: t for t in triage})
                outcome.cache_hits += hits
                outcome.errors.extend(errors)
        return outcome


def _category_for(check_id: str, packs: list[Pack]) -> Category:
    for p in packs:
        for c in p.checks:
            if c.id == check_id:
                return c.category
    return Category.OTHER
