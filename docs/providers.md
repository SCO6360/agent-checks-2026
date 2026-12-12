# Providers and tool installation

## Ollama (local or Proxmox-hosted)

```toml
[llm]
chain = ["ollama:local", "ollama:proxmox"]

[llm.ollama.local]
url = "http://localhost:11434"
model = "qwen2.5-coder:7b"

[llm.ollama.proxmox]
url = "http://ollama.lan:11434"
model = "qwen2.5-coder:32b"
num_ctx = 32768
```

Good code-review models: `qwen2.5-coder` (7b fast, 32b accurate), `deepseek-coder-v2`,
`codestral`. Larger context (`num_ctx`) lets bigger files go in one chunk.
Ollama has no authentication: keep it bound to localhost or behind an authenticating proxy.

Non-localhost endpoints require `--allow-remote`. If a LAN host is as trusted as localhost for
you, set `remote = false` on that endpoint.

## Claude

```bash
uv sync --extra anthropic
export ANTHROPIC_API_KEY=...        # or load from your password manager
agent-checks scan . -p anthropic --allow-remote
```

Model is set in `[llm.anthropic].model`. Code is redacted before sending.

## Binary scanners (all free)

| Tool | Install |
|---|---|
| Gitleaks | https://github.com/gitleaks/gitleaks/releases (single binary) |
| Hadolint | https://github.com/hadolint/hadolint/releases |
| osv-scanner | https://github.com/google/osv-scanner/releases |

Put them on `PATH`; `agent-checks doctor` confirms they are found.
