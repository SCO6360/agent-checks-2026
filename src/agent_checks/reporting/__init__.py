from collections.abc import Callable

from agent_checks.models import ScanResult
from agent_checks.reporting.json_report import to_json
from agent_checks.reporting.markdown import to_markdown
from agent_checks.reporting.sarif import to_sarif

FILE_FORMATS: dict[str, Callable[[ScanResult], str]] = {
    "json": to_json,
    "sarif": to_sarif,
    "md": to_markdown,
}

__all__ = ["FILE_FORMATS", "to_json", "to_markdown", "to_sarif"]
