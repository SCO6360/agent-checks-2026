"""Strip secret values before any text is sent to a model (local or remote)."""

from __future__ import annotations

import re

_PATTERNS = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{10,}"),
    re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}"),
    re.compile(r"\b(ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),  # JWT
)
_ASSIGN = re.compile(
    r"""(?P<k>\b[\w.-]*(password|passwd|secret|api_?key|token|credential)[\w.-]*\s*[:=]\s*)"""
    r"""(?P<q>["']?)(?P<v>[^"'\s,}]{6,})(?P=q)""",
    re.IGNORECASE,
)


def redact(text: str) -> str:
    for pattern in _PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return _ASSIGN.sub(lambda m: f"{m['k']}{m['q']}[REDACTED]{m['q']}", text)
