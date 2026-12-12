# Changelog

## 0.1.0 - 2026-12-12

- Initial scaffold: CLI (`scan`, `doctor`, `init`, `baseline`, `packs list`).
- Scanners: builtin (agentic/LLM AST + regex), Bandit, Semgrep (vendored rules), Gitleaks,
  detect-secrets, pip-audit, osv-scanner, Checkov, Hadolint.
- LLM review + triage via Ollama (local/hosted) or Claude, with redaction and caching.
- Packs: swe-basics, owasp-top10, owasp-llm-top10, agentic; external pack sources.
- Reports: console, JSON, SARIF 2.1.0, Markdown.
