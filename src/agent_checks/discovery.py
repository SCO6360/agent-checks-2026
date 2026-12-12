"""Find the files to scan: git-aware, diff-only by default, skips binaries and huge files."""

from __future__ import annotations

import fnmatch
import subprocess
from dataclasses import dataclass
from pathlib import Path

BINARY_SNIFF_BYTES = 8192


@dataclass(frozen=True)
class FileSet:
    root: Path
    files: list[Path]  # relative to root
    mode: str
    base_ref: str | None = None

    def absolute(self) -> list[Path]:
        return [self.root / f for f in self.files]


def _git(root: Path, *args: str) -> list[str]:
    proc = subprocess.run(
        ["git", "-C", str(root), *args],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git {' '.join(args)} failed")
    return [line for line in proc.stdout.splitlines() if line.strip()]


def is_git_repo(root: Path) -> bool:
    try:
        _git(root, "rev-parse", "--is-inside-work-tree")
    except (RuntimeError, FileNotFoundError):
        return False
    return True


def _is_binary(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return b"\0" in fh.read(BINARY_SNIFF_BYTES)
    except OSError:
        return True


def _excluded(rel: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatch(rel, p) or fnmatch.fnmatch(f"/{rel}", p) for p in patterns)


def _ref_exists(root: Path, ref: str) -> bool:
    try:
        _git(root, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}")
    except RuntimeError:
        return False
    return True


def discover(
    root: Path,
    mode: str = "diff",
    base_ref: str = "main",
    exclude: list[str] | None = None,
    max_file_bytes: int = 1_000_000,
) -> FileSet:
    root = root.resolve()
    exclude = exclude or []
    candidates: list[str]
    effective_mode = mode

    if is_git_repo(root):
        tracked_and_new = _git(root, "ls-files", "--cached", "--others", "--exclude-standard")
        if mode == "diff":
            base = base_ref
            if not _ref_exists(root, base) and _ref_exists(root, f"origin/{base}"):
                base = f"origin/{base}"
            if _ref_exists(root, base):
                # Committed changes since the merge-base + staged/unstaged + untracked.
                changed = set(_git(root, "diff", "--name-only", f"{base}...HEAD"))
                changed |= set(_git(root, "diff", "--name-only", "HEAD"))
                changed |= set(_git(root, "ls-files", "--others", "--exclude-standard"))
                candidates = sorted(changed & set(tracked_and_new))
                base_ref = base
            else:
                effective_mode = "all"
                candidates = tracked_and_new
        else:
            candidates = tracked_and_new
    else:
        effective_mode = "all"
        candidates = [
            str(p.relative_to(root)).replace("\\", "/") for p in root.rglob("*") if p.is_file()
        ]

    files: list[Path] = []
    for rel in candidates:
        if _excluded(rel, exclude) or rel.startswith((".git/", ".agent-checks/")):
            continue
        path = root / rel
        if not path.is_file() or path.is_symlink():
            continue
        if path.stat().st_size > max_file_bytes or _is_binary(path):
            continue
        files.append(Path(rel))

    return FileSet(
        root=root,
        files=files,
        mode=effective_mode,
        base_ref=base_ref if effective_mode == "diff" else None,
    )
