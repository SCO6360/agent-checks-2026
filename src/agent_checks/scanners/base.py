"""Scanner plugin interface. Each scanner is optional and skipped cleanly if unavailable."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

from agent_checks.discovery import FileSet
from agent_checks.models import Finding


@dataclass
class ScanContext:
    fileset: FileSet
    timeout_s: float = 300.0
    offline: bool = False
    rules_dir: Path | None = None
    extra: dict[str, Any] = field(default_factory=dict)


class ScannerUnavailableError(Exception):
    pass


class Scanner(ABC):
    name: ClassVar[str]
    needs_network: ClassVar[bool] = False
    executable: ClassVar[str | None] = None

    def available(self) -> tuple[bool, str]:
        if self.executable is None:
            return True, "built in"
        path = which(self.executable)
        return (True, path) if path else (False, f"'{self.executable}' not found on PATH")

    @abstractmethod
    def scan(self, ctx: ScanContext) -> list[Finding]:
        """Run the scanner and return normalized findings."""


def which(executable: str) -> str | None:
    """Look on PATH and next to the running interpreter (the project venv)."""
    found = shutil.which(executable)
    if found:
        return found
    venv_bin = Path(sys.executable).parent
    for candidate in (venv_bin / executable, venv_bin / f"{executable}.exe"):
        if candidate.is_file():
            return str(candidate)
    return None


def run_tool(
    args: list[str],
    cwd: Path,
    timeout_s: float,
    ok_codes: tuple[int, ...] = (0, 1),
) -> str:
    """Run an external tool with an argument list (never a shell) and return stdout."""
    exe = which(args[0])
    if exe is None:
        raise ScannerUnavailableError(f"{args[0]} not installed")
    proc = subprocess.run(
        [exe, *args[1:]],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    if proc.returncode not in ok_codes:
        msg = (proc.stderr or proc.stdout).strip().splitlines()[-5:]
        raise RuntimeError(f"{args[0]} exited {proc.returncode}: {' | '.join(msg)}")
    return proc.stdout


def parse_json(text: str) -> Any:
    text = text.strip()
    if not text:
        return None
    return json.loads(text)


def rel_path(root: Path, raw: str) -> str:
    path = Path(raw)
    if path.is_absolute():
        try:
            path = path.resolve().relative_to(root)
        except ValueError:
            return raw.replace("\\", "/")
    return str(path).replace("\\", "/").removeprefix("./")
