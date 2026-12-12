# agent-checks

Private, **offline-first** security review for local repositories: run it before you push to
`main`. It combines free/open-source scanners with an optional LLM review (local Ollama,
your own hosted Ollama servers, or Claude) and checks for:

1. **Software-engineering basics** (`swe-basics` pack)
2. **Agentic & AI risks** (`agentic`, `owasp-llm-top10` packs + built-in AST checks)
3. **OWASP Top 10** (`owasp-top10` pack + Bandit/Semgrep)
4. **Your own principles**: point `extra_pack_sources` at your checklist repo

No subscriptions, no accounts, no telemetry. Works with no network and no LLM at all.

## Requirements

- Python 3.11+ and git
- [uv](https://docs.astral.sh/uv/): `curl -LsSf https://astral.sh/uv/install.sh | sh`
- Optional: [Ollama](https://ollama.com) with a code model (`ollama pull qwen2.5-coder:7b`),
  Gitleaks / Hadolint / osv-scanner binaries (see [docs/providers.md](docs/providers.md))

## Quick start

```bash
git clone <this private repo> && cd agent-checks-2026
uv sync --all-extras            # installs agent-checks + Bandit, Semgrep, detect-secrets, Checkov, pip-audit, anthropic
uv run agent-checks doctor      # what scanners/LLMs are available
```

Install it as a global command so you can scan any repo before pushing:

```bash
uv tool install --editable ".[scanners,anthropic]"
cd ~/src/my-repo
agent-checks scan                 # changes vs main + staged/unstaged/untracked files
agent-checks scan --all           # whole repo
agent-checks scan --no-llm        # deterministic scanners only (fastest)
agent-checks scan -p anthropic --allow-remote   # review with Claude
```

Exit codes: `0` clean, `1` findings at/above `--fail-on` (default `high`), `2` error.

## How it works

```
discover (git-aware, diff vs main by default)
  -> scanners in parallel (each optional; skipped if not installed)
  -> normalise + dedupe across tools, redact secrets from snippets
  -> LLM review per file against the selected packs + triage of scanner hits (optional)
  -> baseline + confidence filter -> severity gate -> console / JSON / SARIF / Markdown
```

| Scanner | Covers | Install | Network |
|---|---|---|---|
| builtin | agentic/LLM patterns (model output -> exec, auto-approved tools, exposed Ollama), secrets, TLS off, SQLi, inventory hosts | included | no |
| Bandit | Python SAST | `--extra scanners` | no |
| Semgrep CE | vendored rules in `rules/semgrep` (no registry/login, `--metrics=off`) | `--extra scanners` | no |
| detect-secrets | secrets | `--extra scanners` | no |
| Gitleaks | secrets | binary | no |
| Checkov | Terraform / Docker / compose / k8s / Actions | `--extra scanners` | no (`--skip-download`) |
| Hadolint | Dockerfiles | binary | no |
| pip-audit | Python dependency CVEs | `--extra scanners` | yes (free OSV/PyPI) |
| osv-scanner | lockfiles for all ecosystems | binary | yes (free OSV) |

Use `--offline` to skip the two network scanners.

## LLM providers

| Provider | Selected with | Notes |
|---|---|---|
| Local Ollama | `-p ollama:local` | default; code never leaves the machine |
| Hosted Ollama (e.g. Proxmox) | `-p ollama:proxmox --allow-remote` | any number of named endpoints in config |
| Claude | `-p anthropic --allow-remote` | `uv sync --extra anthropic`, key in `ANTHROPIC_API_KEY` |
| None | `--no-llm` | deterministic scanners only |

Without `-p` the `[llm].chain` in config is tried in order and the first healthy, permitted
provider is used; if none is reachable the scan still runs deterministically.

**Safety of the agent itself**
- Anything not on `localhost` is "remote" and needs `--allow-remote`, every time.
- Secrets are redacted before any prompt is built, and from all report snippets.
- Repo content is framed as untrusted data; the model has **no tools** and can only return JSON,
  which is schema-validated. A model "false positive" verdict lowers confidence, it never
  silently deletes a finding.
- Responses are cached by (file content, packs, model, prompt version) for fast re-runs.

## Configuration

```bash
uv run agent-checks init ~/src/my-repo   # writes agent-checks.toml (see config/agent-checks.example.toml)
```

Lookup order: `--config`, `<repo>/agent-checks.toml`, `~/.config/agent-checks/config.toml`.
Never put API keys in config files.

- **Services inventory**: describe your Proxmox services (`config/services.example.yaml`) and
  set `services_file`. Hardcoded internal hosts/IPs are flagged and the LLM gets the context.
- **Your own checklist**: add a local path or git URL to `extra_pack_sources`; every
  `checks.yaml` found inside is loaded and enabled. See [docs/writing-a-pack.md](docs/writing-a-pack.md).
- **Accepting existing findings**: `agent-checks baseline <repo>` writes
  `.agent-checks/baseline.json` (commit it). Suppress a single line with `# agent-checks: ignore`.

## Reports

```bash
agent-checks scan . -f sarif -o reports/scan.sarif   # VS Code SARIF viewer / GitHub code scanning
agent-checks scan . -f md -o reports/scan.md
agent-checks scan . -f json
```

## Repository layout

```
src/agent_checks/      the package (cli, pipeline, scanners/, llm/, packs/, reporting/)
packs/                 built-in checklists (YAML) - swe-basics, owasp-top10, owasp-llm-top10, agentic
rules/semgrep/         vendored Semgrep rules (no registry needed)
config/                example config + services inventory (copy, don't edit in place)
tests/                 unit tests; tests/fixtures/ is intentionally vulnerable (fake secrets)
docs/                  architecture, adding a scanner, writing a pack, providers
agent-checks.toml      config used when this repo scans itself
.agent-checks/         baseline.json (committed); cache/ (ignored)
```

**Committed:** `uv.lock`, `agent-checks.toml`, `.agent-checks/baseline.json`.
**Never committed** (gitignored): `.env*`, keys, `config/services.yaml` (your real Proxmox
inventory), `reports/`, `*.sarif`, `.agent-checks/cache/`.

## Development

```bash
uv sync --all-extras
uv run pre-commit install        # optional: ruff, mypy, gitleaks on every commit
uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest
uv run agent-checks scan . --all --no-llm     # self-scan (CI runs this too)
```

See [docs/architecture.md](docs/architecture.md), [docs/adding-a-scanner.md](docs/adding-a-scanner.md),
[docs/writing-a-pack.md](docs/writing-a-pack.md) and [docs/providers.md](docs/providers.md).

## Roadmap

- Plug in the personal security-principles repo via `extra_pack_sources`
- Optional git pre-push hook wrapper
- More vendored Semgrep rules (JS/TS, Go, shell)
