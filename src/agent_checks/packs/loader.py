"""Policy packs: YAML checklists that drive the LLM review and map to scanner rules.

Sources, in order: built-in packs shipped with agent-checks, then `extra_pack_sources`
(local directories or git URLs - e.g. your own security-principles repo). A later pack
with the same name overrides an earlier one, so you can replace any built-in pack.
"""

from __future__ import annotations

import hashlib
import subprocess
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, ValidationError

from agent_checks.errors import ConfigError
from agent_checks.models import Category, Severity

PACK_FILE = "checks.yaml"
CACHE_DIR = Path.home() / ".cache" / "agent-checks" / "packs"


class Check(BaseModel):
    id: str
    title: str
    severity: Severity = Severity.MEDIUM
    category: Category = Category.OTHER
    description: str = ""
    look_for: str = ""
    references: list[str] = Field(default_factory=list)
    scanner_rules: list[str] = Field(default_factory=list)


class Pack(BaseModel):
    name: str
    version: str = "1"
    description: str = ""
    applies_to: list[str] = Field(default_factory=list)  # glob patterns; empty = all files
    checks: list[Check]
    source: str = ""

    def prompt_block(self) -> str:
        lines = [f"## {self.name} (v{self.version})"]
        for c in self.checks:
            hint = f" Look for: {c.look_for}" if c.look_for else ""
            lines.append(f"- [{c.id}] {c.title} ({c.severity.value}).{hint}")
        return "\n".join(lines)


def builtin_packs_dir() -> Path:
    here = Path(__file__).resolve()
    installed = here.parent.parent / "_data" / "packs"
    if installed.is_dir():
        return installed
    return here.parents[3] / "packs"  # source checkout: <repo>/packs


def builtin_rules_dir() -> Path:
    here = Path(__file__).resolve()
    installed = here.parent.parent / "_data" / "rules"
    return installed if installed.is_dir() else here.parents[3] / "rules"


def _resolve_source(source: str, refresh: bool = False) -> Path:
    if source.startswith(("https://", "git@", "ssh://")):
        dest = CACHE_DIR / hashlib.sha256(source.encode()).hexdigest()[:16]
        if dest.is_dir() and not refresh:
            return dest
        if dest.is_dir():
            cmd = ["git", "-C", str(dest), "pull", "--ff-only", "--quiet"]
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            cmd = ["git", "clone", "--depth", "1", "--quiet", source, str(dest)]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=120)
        if proc.returncode != 0 and not dest.is_dir():
            raise ConfigError(f"Could not fetch pack source {source}: {proc.stderr.strip()}")
        return dest
    path = Path(source).expanduser()
    if not path.is_dir():
        raise ConfigError(f"Pack source is not a directory: {source}")
    return path


def _load_pack_file(path: Path) -> Pack:
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        raw.setdefault("name", path.parent.name)
        return Pack.model_validate({**raw, "source": str(path)})
    except (yaml.YAMLError, ValidationError) as exc:
        raise ConfigError(f"Invalid pack {path}: {exc}") from exc


def discover_packs(
    extra_sources: list[str] | None = None, refresh: bool = False
) -> dict[str, Pack]:
    roots = [builtin_packs_dir()] + [_resolve_source(s, refresh) for s in extra_sources or []]
    packs: dict[str, Pack] = {}
    for root in roots:
        if not root.is_dir():
            continue
        for pack_file in sorted(root.rglob(PACK_FILE)):
            if ".git" in pack_file.parts:
                continue
            pack = _load_pack_file(pack_file)
            packs[pack.name] = pack
    return packs


def load_packs(
    names: list[str], extra_sources: list[str] | None = None, refresh: bool = False
) -> list[Pack]:
    available = discover_packs(extra_sources, refresh)
    # Packs coming from extra sources are always enabled: that is why you added them.
    selected = set(names)
    builtin_root = str(builtin_packs_dir())
    selected |= {n for n, p in available.items() if not p.source.startswith(builtin_root)}
    missing = [n for n in names if n not in available]
    if missing:
        raise ConfigError(f"Unknown pack(s): {', '.join(missing)}. Available: {sorted(available)}")
    return [available[n] for n in sorted(selected)]
