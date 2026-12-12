from agent_checks.models import ScanResult


def to_json(result: ScanResult) -> str:
    return result.model_dump_json(indent=2)
