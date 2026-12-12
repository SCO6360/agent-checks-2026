"""Fast built-in checks with no external dependencies.

Focus: agentic/LLM risks that generic SAST tools do not know about, plus a few
high-signal universal checks. Regexes are line-based for speed; the Python AST pass
catches what regexes cannot (e.g. model output flowing into eval/exec/subprocess).
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from agent_checks.models import Category, Finding, Location, Severity
from agent_checks.scanners.base import ScanContext, Scanner

CODE_EXT = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".go",
    ".rb",
    ".java",
    ".cs",
    ".php",
    ".rs",
    ".sh",
    ".bash",
    ".ps1",
}
CONFIG_EXT = {".yml", ".yaml", ".toml", ".json", ".ini", ".cfg", ".conf", ".env", ".tf"}


@dataclass(frozen=True)
class LineRule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    category: Category
    recommendation: str
    extensions: frozenset[str] | None = None  # None = all text files
    references: tuple[str, ...] = ()


def _r(p: str) -> re.Pattern[str]:
    return re.compile(p, re.IGNORECASE)


LINE_RULES: tuple[LineRule, ...] = (
    LineRule(
        "AC-SEC-001",
        "Private key material committed",
        _r(r"-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
        Severity.CRITICAL,
        Category.SECRETS,
        "Remove the key, rotate it, and purge it from git history.",
    ),
    LineRule(
        "AC-SEC-002",
        "Anthropic / OpenAI style API key literal",
        re.compile(r"\b(sk-ant-[A-Za-z0-9_\-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,})"),
        Severity.CRITICAL,
        Category.SECRETS,
        "Load API keys from the environment or a secret manager; rotate the exposed key.",
    ),
    LineRule(
        "AC-SEC-003",
        "Hardcoded credential assignment",
        _r(
            r"""\b\w*(password|passwd|secret|api_?key|token|auth)\w*\s*[:=]\s*["'](?![A-Z0-9_]+["'])[^"'\s${}<>]{8,}["']"""
        ),
        Severity.HIGH,
        Category.SECRETS,
        "Move the value to an environment variable or secret store.",
    ),
    LineRule(
        "AC-NET-001",
        "TLS verification disabled",
        _r(
            r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true"
            r"|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"
        ),
        Severity.HIGH,
        Category.CONFIG,
        "Keep certificate verification on; trust your internal CA instead of disabling checks.",
        references=("https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",),
    ),
    LineRule(
        "AC-NET-002",
        "Service bound to all interfaces",
        _r(r"""(host\s*[:=]\s*["']0\.0\.0\.0["']|--host[= ]0\.0\.0\.0|0\.0\.0\.0:\d+:\d+)"""),
        Severity.LOW,
        Category.CONFIG,
        "Bind to 127.0.0.1 or a specific interface unless the service must be reachable.",
    ),
    LineRule(
        "AC-CFG-001",
        "Debug mode enabled",
        _r(r"\bDEBUG\s*[:=]\s*(True|1|['\"]true['\"])|app\.run\([^)]*debug\s*=\s*True"),
        Severity.MEDIUM,
        Category.CONFIG,
        "Drive debug mode from configuration and keep it off outside development.",
    ),
    LineRule(
        "AC-CFG-002",
        "Wildcard CORS origin",
        _r(r"""Access-Control-Allow-Origin["']?\s*[:,]\s*["']\*|allow_origins\s*=\s*\[\s*["']\*"""),
        Severity.MEDIUM,
        Category.CONFIG,
        "Restrict CORS to the origins that need access.",
    ),
    LineRule(
        "AC-CFG-003",
        "Docker container runs privileged or with host namespaces",
        _r(
            r"privileged:\s*true|--privileged|network_mode:\s*[\"']?host|pid:\s*[\"']?host"
            r"|/var/run/docker\.sock"
        ),
        Severity.HIGH,
        Category.CONFIG,
        "Drop privileged mode, host namespaces and docker.sock mounts; grant only needed caps.",
    ),
    LineRule(
        "AC-INJ-001",
        "Shell execution with shell=True",
        re.compile(r"subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\(|os\.popen\("),
        Severity.HIGH,
        Category.INJECTION,
        "Pass an argument list without a shell; never interpolate untrusted input into commands.",
        frozenset({".py"}),
    ),
    LineRule(
        "AC-INJ-002",
        "SQL built with string formatting",
        _r(
            r"""(execute|executemany|raw|query)\s*\(\s*(f["']|["'][^"']*["']\s*(%|\+|\.format))"""
            r"[^)]*\b(select|insert|update|delete|where)\b"
        ),
        Severity.HIGH,
        Category.INJECTION,
        "Use parameterised queries.",
        references=("https://owasp.org/Top10/A03_2021-Injection/",),
    ),
    LineRule(
        "AC-DES-001",
        "Unsafe deserialization",
        re.compile(
            r"\bpickle\.loads?\(|\byaml\.load\((?![^)]*SafeLoader)|\bmarshal\.loads?\("
            r"|torch\.load\((?![^)]*weights_only\s*=\s*True)"
        ),
        Severity.HIGH,
        Category.INJECTION,
        "Use safe loaders (yaml.safe_load, weights_only=True, JSON) for untrusted data.",
    ),
    LineRule(
        "AC-AI-001",
        "Remote code from model hub trusted",
        _r(r"trust_remote_code\s*=\s*True"),
        Severity.HIGH,
        Category.LLM,
        "Avoid trust_remote_code or pin a reviewed revision (revision=<commit sha>).",
        references=("https://genai.owasp.org/llmrisk/llm032025-supply-chain/",),
    ),
    LineRule(
        "AC-AI-002",
        "Agent tool execution auto-approved / sandbox disabled",
        _r(
            r"(dangerously[-_]?skip[-_]?permissions|auto_?approve\s*[:=]\s*true"
            r"|allow_dangerous_code\s*=\s*True|allow_dangerous_requests\s*=\s*True"
            r"|bypassPermissions|sandbox\s*[:=]\s*(false|none))"
        ),
        Severity.HIGH,
        Category.AGENTIC,
        "Require human approval or an allowlist for agent tools with side effects.",
        references=("https://genai.owasp.org/llmrisk/llm062025-excessive-agency/",),
    ),
    LineRule(
        "AC-AI-003",
        "Ollama / model server exposed on all interfaces",
        _r(r"OLLAMA_HOST\s*[:=]\s*['\"]?0\.0\.0\.0|OLLAMA_ORIGINS\s*[:=]\s*['\"]?\*"),
        Severity.MEDIUM,
        Category.LLM,
        "Ollama has no auth; keep it on localhost or behind an authenticating reverse proxy.",
    ),
    LineRule(
        "AC-AI-004",
        "Prompt-injection-prone instruction override text",
        _r(r"ignore (all )?(previous|prior|above) instructions"),
        Severity.MEDIUM,
        Category.LLM,
        "Check whether this text reaches a model; treat repo/user content as untrusted data.",
    ),
)

LLM_CALL_ATTRS = {
    "create",
    "generate",
    "chat",
    "invoke",
    "complete",
    "completion",
    "run",
    "ainvoke",
    "acreate",
    "stream",
}
LLM_HINTS = (
    "llm",
    "model",
    "client",
    "chat",
    "agent",
    "openai",
    "anthropic",
    "ollama",
    "completion",
    "messages",
    "chain",
)
DANGEROUS_SINKS = {
    "eval",
    "exec",
    "compile",
    "system",
    "popen",
    "run",
    "call",
    "check_output",
    "Popen",
    "check_call",
}


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_call_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _call_name(node.func)
    return ""


class _PyVisitor(ast.NodeVisitor):
    """Track variables assigned from LLM calls and flag them reaching dangerous sinks."""

    def __init__(self) -> None:
        self.tainted: set[str] = set()
        self.hits: list[tuple[int, str, str, Severity, Category, str]] = []

    def _is_llm_call(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        name = _call_name(node.func).lower()
        last = name.rsplit(".", 1)[-1]
        return last in LLM_CALL_ATTRS and any(h in name for h in LLM_HINTS)

    def _expr_tainted(self, node: ast.AST) -> bool:
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name) and sub.id in self.tainted:
                return True
            if self._is_llm_call(sub):
                return True
        return False

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._expr_tainted(node.value):
            for target in node.targets:
                for sub in ast.walk(target):
                    if isinstance(sub, ast.Name):
                        self.tainted.add(sub.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _call_name(node.func)
        last = name.rsplit(".", 1)[-1]
        sink = last in DANGEROUS_SINKS and (name in {"eval", "exec", "compile"} or "." in name)
        if sink and any(self._expr_tainted(a) for a in node.args):
            self.hits.append(
                (
                    node.lineno,
                    "AC-AI-010",
                    f"Model output flows into {name}()",
                    Severity.CRITICAL,
                    Category.AGENTIC,
                    "Never execute model output directly. Parse it into a fixed schema and "
                    "dispatch to allowlisted actions.",
                )
            )
        if name in {"eval", "exec"} and not any(self._expr_tainted(a) for a in node.args):
            self.hits.append(
                (
                    node.lineno,
                    "AC-INJ-010",
                    f"Use of {name}()",
                    Severity.MEDIUM,
                    Category.INJECTION,
                    "Avoid eval/exec; use ast.literal_eval or explicit parsing.",
                )
            )
        if (
            name.startswith(("requests.", "httpx."))
            and last in {"get", "post", "put", "delete", "patch", "request"}
            and not any(k.arg == "timeout" for k in node.keywords)
        ):
            self.hits.append(
                (
                    node.lineno,
                    "AC-SWE-001",
                    "HTTP call without timeout",
                    Severity.LOW,
                    Category.SWE,
                    "Always pass timeout= so a slow service cannot hang the process.",
                )
            )
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        broad = node.type is None or (
            isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"}
        )
        if broad and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            self.hits.append(
                (
                    node.lineno,
                    "AC-SWE-002",
                    "Exception silently swallowed",
                    Severity.LOW,
                    Category.SWE,
                    "Catch specific exceptions and log or re-raise them.",
                )
            )
        self.generic_visit(node)


class BuiltinScanner(Scanner):
    name = "builtin"

    def scan(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        internal_hosts: list[str] = ctx.extra.get("internal_hosts", [])
        host_re = (
            re.compile("|".join(re.escape(h) for h in internal_hosts)) if internal_hosts else None
        )
        for rel in ctx.fileset.files:
            path = ctx.fileset.root / rel
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel_s = str(rel).replace("\\", "/")
            findings.extend(self._line_rules(rel_s, path, text, host_re))
            if path.suffix == ".py":
                findings.extend(self._python_ast(rel_s, text))
        return findings

    def _line_rules(
        self, rel: str, path: Path, text: str, host_re: re.Pattern[str] | None
    ) -> list[Finding]:
        out: list[Finding] = []
        suffix = path.suffix.lower()
        is_dockerish = path.name.lower().startswith(("dockerfile", "docker-compose", "compose"))
        is_env = path.name.lower().startswith(".env")
        if suffix not in CODE_EXT | CONFIG_EXT and not is_dockerish and not is_env:
            return out
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "agent-checks: ignore" in line:
                continue
            for rule in LINE_RULES:
                if rule.extensions and suffix not in rule.extensions:
                    continue
                if rule.pattern.search(line):
                    out.append(
                        Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            category=rule.category,
                            source=self.name,
                            location=Location(path=rel, start_line=lineno, end_line=lineno),
                            recommendation=rule.recommendation,
                            references=list(rule.references),
                            snippet=line.strip()[:200],
                            confidence=0.7,
                        )
                    )
            if host_re and host_re.search(line):
                out.append(
                    Finding(
                        rule_id="AC-INV-001",
                        title="Hardcoded internal host/IP from services inventory",
                        severity=Severity.LOW,
                        category=Category.CONFIG,
                        source=self.name,
                        location=Location(path=rel, start_line=lineno, end_line=lineno),
                        recommendation="Read hostnames/IPs from configuration so infrastructure "
                        "layout is not published with the code.",
                        snippet=line.strip()[:200],
                        confidence=0.8,
                    )
                )
        return out

    def _python_ast(self, rel: str, text: str) -> list[Finding]:
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):
            return []
        visitor = _PyVisitor()
        visitor.visit(tree)
        lines = text.splitlines()
        return [
            Finding(
                rule_id=rule_id,
                title=title,
                severity=sev,
                category=cat,
                source=self.name,
                location=Location(path=rel, start_line=lineno, end_line=lineno),
                recommendation=rec,
                confidence=0.8,
                snippet=lines[lineno - 1].strip()[:200] if lineno <= len(lines) else None,
            )
            for lineno, rule_id, title, sev, cat, rec in visitor.hits
            if lineno > len(lines) or "agent-checks: ignore" not in lines[lineno - 1]
        ]
