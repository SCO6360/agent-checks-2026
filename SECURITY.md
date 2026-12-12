# Security policy

This is a private repository. Report issues directly to the maintainer.

Principles this tool follows about itself:

- No secrets in config files; API keys only via environment variables.
- Code leaves the machine only with an explicit `--allow-remote`, and is redacted first.
- LLMs receive repository content as untrusted data, get no tools, and return schema-validated
  JSON only.
- External tools run with argument lists (never a shell) and timeouts.
- Fixtures under `tests/fixtures/` are intentionally vulnerable and contain only fake secrets.
