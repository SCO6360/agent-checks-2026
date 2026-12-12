# Contributing

```bash
uv sync --all-extras
uv run pre-commit install   # optional: ruff, mypy, gitleaks on commit
```

Before pushing: `uv run ruff check . && uv run ruff format --check . && uv run mypy && uv run pytest`
and `uv run agent-checks scan . --no-llm`.

- New scanner: see docs/adding-a-scanner.md.
- New checklist: see docs/writing-a-pack.md.
- Keep every external tool optional and every network call explicit.
