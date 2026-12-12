# Writing a policy pack

A pack is a directory containing `checks.yaml`. Packs drive the LLM review (each check is
listed in the prompt) and document what the deterministic rules map to.

```yaml
name: my-principles          # unique; same name as a built-in pack replaces it
version: "3"                 # bump to invalidate cached LLM results
description: House security principles
checks:
  - id: P01
    title: Agents run with least privilege
    severity: high           # info | low | medium | high | critical
    category: agentic        # secrets injection dependency config agentic llm swe crypto other
    look_for: agent tools using admin tokens or the user's personal credentials
    references: [https://example.internal/principles#p01]
    scanner_rules: [AC-AI-002]
```

## Using your GitHub principles repo

```toml
extra_pack_sources = ["git@github.com:<you>/security-principles.git"]
```

The repo is shallow-cloned to `~/.cache/agent-checks/packs/` (uses your existing git/SSH auth,
so a private repo works). Refresh with `agent-checks packs list --refresh`. Every
`checks.yaml` anywhere in the repo is loaded, and packs from extra sources are always enabled.
