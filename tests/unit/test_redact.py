from agent_checks.llm.redact import redact


def test_redacts_known_formats() -> None:
    text = (
        'key = "sk-' + 'ant-api03-abcdefghijklmnopqrstuvwxyz"\n'  # split: avoid push protection
        "tok: ghp_abcdefghijklmnopqrstuvwxyz0123\n"
        "aws AKIAIOSFODNN7EXAMPLE\n"
        'DB_PASSWORD = "SuperSecretPassw0rd!"\n'
    )
    out = redact(text)
    for secret in ("sk-ant-api03", "ghp_abc", "AKIAIOSFODNN7EXAMPLE", "SuperSecretPassw0rd"):
        assert secret not in out
    assert out.count("[REDACTED]") >= 4


def test_leaves_code_alone() -> None:
    code = "def add(a, b):\n    return a + b\n"
    assert redact(code) == code
