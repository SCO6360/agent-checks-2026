# Adding a scanner

1. Create `src/agent_checks/scanners/<tool>.py`:

```python
class MyToolScanner(Scanner):
    name = "mytool"
    executable = "mytool"  # None for pure-Python checks
    needs_network = False  # True -> skipped with --offline

    def scan(self, ctx: ScanContext) -> list[Finding]:
        out = run_tool(
            ["mytool", "--json", *map(str, ctx.fileset.files)],
            cwd=ctx.fileset.root,
            timeout_s=ctx.timeout_s,
        )
        return [Finding(...) for r in parse_json(out) or []]
```

2. Register it in `scanners/__init__.py` (`REGISTRY`) and add its name to the default
   `ScanSettings.scanners` list and `config/agent-checks.example.toml`.
3. Map the tool's severities with `Severity.parse` and pick a `Category` so cross-tool dedupe
   works (same path + line + category = one finding).
4. Only report paths in `ctx.fileset.files` (diff mode). Never use `shell=True`; `run_tool`
   takes an argument list.
5. Add a unit test with a captured JSON sample of the tool's output.
