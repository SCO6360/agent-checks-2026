# Architecture

```
src/agent_checks/
  cli.py          Typer commands: scan, doctor, init, baseline, packs list
  config.py       Settings (TOML, no secrets) + services inventory (YAML)
  discovery.py    git-aware file selection (diff vs base ref, or all), binary/size filters
  pipeline.py     discover -> scanners (thread pool) -> enrich/dedupe -> LLM -> policy
  models.py       Finding / Severity / Category / ScanResult (single shared schema)
  policy.py       dedupe, triage application, baseline, confidence filter, severity gate
  scanners/       one adapter per tool + builtin regex/AST checks; REGISTRY in __init__
  llm/            providers (ollama, anthropic), router, prompts, review, redact, cache
  packs/          checklist loader (built-in + extra dirs / git URLs)
  reporting/      console (rich), json, sarif, markdown
packs/            built-in checklists (YAML)
rules/semgrep/    vendored Semgrep rules
```

Design rules:

- **Every external tool is optional.** A missing tool is reported by `doctor` and skipped;
  one failing tool never fails the scan.
- **One finding schema.** Scanners normalise into `Finding`; everything downstream (dedupe,
  LLM triage, baseline, reporters) works on that.
- **Deterministic first, LLM second.** The LLM adds design-level findings and triages scanner
  hits, but cannot remove a finding outright.
- **Fingerprints** are `rule | path | hash(line text)`, so baselines survive code moving.
- **Speed**: scanners run in parallel; only diffed files are scanned by default; LLM review
  prioritises files with scanner hits or agent/LLM code, runs `concurrency` files at once, and
  caches responses on disk (`~/.cache/agent-checks/llm`).
