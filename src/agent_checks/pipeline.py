"""Orchestration: discover -> scanners (parallel) -> LLM review -> policy."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from agent_checks.config import Settings, load_services
from agent_checks.discovery import FileSet, discover
from agent_checks.llm import LLMProvider
from agent_checks.llm.cache import ResponseCache
from agent_checks.llm.redact import redact
from agent_checks.llm.review import Reviewer
from agent_checks.models import Finding, ScannerStatus, ScanResult
from agent_checks.packs import load_packs
from agent_checks.packs.loader import builtin_rules_dir
from agent_checks.policy import apply_triage, dedupe, filter_findings, load_baseline
from agent_checks.scanners import REGISTRY, ScanContext, Scanner, ScannerUnavailableError

Progress = Callable[[str], None]


@dataclass
class ScanOptions:
    root: Path
    settings: Settings
    provider: LLMProvider | None = None
    use_cache: bool = True
    apply_baseline: bool = True
    notes: list[str] = field(default_factory=list)


def _run_scanner(scanner: Scanner, ctx: ScanContext) -> tuple[list[Finding], ScannerStatus]:
    status = ScannerStatus(name=scanner.name, available=False)
    ok, detail = scanner.available()
    status.available, status.detail = ok, detail
    if not ok:
        return [], status
    if scanner.needs_network and ctx.offline:
        status.detail = "skipped (offline mode)"
        return [], status
    started = time.perf_counter()
    try:
        findings = scanner.scan(ctx)
        status.ran = True
    except ScannerUnavailableError as exc:
        status.available, status.detail, findings = False, str(exc), []
    except Exception as exc:  # one broken tool must not kill the whole scan
        status.detail, findings = f"error: {exc}", []
    status.duration_s = round(time.perf_counter() - started, 2)
    status.findings = len(findings)
    return findings, status


def enrich(root: Path, findings: list[Finding]) -> list[Finding]:
    """Add a line hash (stable baselines) and redact secrets from every reported snippet."""
    lines_cache: dict[str, list[str]] = {}
    out = []
    for f in findings:
        update: dict[str, object] = {}
        line_no = f.location.start_line
        if line_no:
            if f.location.path not in lines_cache:
                try:
                    text = (root / f.location.path).read_text(encoding="utf-8", errors="replace")
                    lines_cache[f.location.path] = text.splitlines()
                except OSError:
                    lines_cache[f.location.path] = []
            lines = lines_cache[f.location.path]
            if 0 < line_no <= len(lines):
                stripped = lines[line_no - 1].strip()
                update["line_hash"] = hashlib.sha256(stripped.encode()).hexdigest()[:12]
        if f.snippet:
            update["snippet"] = redact(f.snippet)
        out.append(f.model_copy(update=update) if update else f)
    return out


def run_scanners(
    fileset: FileSet, settings: Settings, internal_hosts: list[str]
) -> tuple[list[Finding], list[ScannerStatus]]:
    ctx = ScanContext(
        fileset=fileset,
        timeout_s=settings.scan.scanner_timeout_s,
        offline=settings.scan.offline,
        rules_dir=builtin_rules_dir(),
        extra={"internal_hosts": internal_hosts},
    )
    scanners = [REGISTRY[name]() for name in settings.scan.scanners if name in REGISTRY]
    findings: list[Finding] = []
    statuses: list[ScannerStatus] = []
    with ThreadPoolExecutor(max_workers=max(1, len(scanners))) as pool:
        for found, status in pool.map(lambda s: _run_scanner(s, ctx), scanners):
            findings.extend(found)
            statuses.append(status)
    return findings, statuses


def run_scan(opts: ScanOptions, progress: Progress = lambda _msg: None) -> ScanResult:
    started = time.perf_counter()
    s = opts.settings
    fileset = discover(
        opts.root,
        mode=s.scan.mode,
        base_ref=s.scan.base_ref,
        exclude=s.scan.exclude,
        max_file_bytes=s.scan.max_file_bytes,
    )
    progress(
        f"{len(fileset.files)} files ({fileset.mode}"
        f"{' vs ' + fileset.base_ref if fileset.base_ref else ''})"
    )

    services_path = Path(s.services_file).expanduser() if s.services_file else None
    if services_path and not services_path.is_absolute():
        services_path = fileset.root / services_path
    services = load_services(services_path)
    internal_hosts = [h for svc in services for h in (svc.host, svc.ip) if h]

    progress("running scanners")
    findings, statuses = run_scanners(fileset, s, internal_hosts)
    findings = dedupe(enrich(fileset.root, findings))

    provider_label = None
    if opts.provider is not None and fileset.files:
        provider_label = opts.provider.label
        packs = load_packs(s.packs, s.extra_pack_sources)
        progress(f"LLM review with {provider_label}")
        reviewer = Reviewer(
            opts.provider, s.llm, packs, services, ResponseCache(enabled=opts.use_cache)
        )
        outcome = reviewer.run(fileset.root, fileset.files, findings)
        findings = apply_triage(findings, outcome.triage)
        findings = dedupe(findings + outcome.findings)
        statuses.append(
            ScannerStatus(
                name="llm-review",
                available=True,
                ran=True,
                findings=len(outcome.findings),
                detail=f"{outcome.files_reviewed} files, {outcome.cache_hits} cached"
                + (f", {len(outcome.errors)} errors" if outcome.errors else ""),
            )
        )
        opts.notes.extend(outcome.errors[:10])

    baseline = (
        load_baseline(fileset.root / s.policy.baseline_file) if opts.apply_baseline else set()
    )
    findings = filter_findings(findings, baseline, s.policy.min_confidence)
    return ScanResult(
        root=fileset.root,
        files_scanned=len(fileset.files),
        findings=findings,
        scanners=statuses,
        llm_provider=provider_label,
        duration_s=round(time.perf_counter() - started, 2),
    )
