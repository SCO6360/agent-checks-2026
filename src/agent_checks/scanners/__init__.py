"""Scanner registry. Add a new scanner by subclassing Scanner and registering it here."""

from agent_checks.scanners.bandit import BanditScanner
from agent_checks.scanners.base import ScanContext, Scanner, ScannerUnavailableError
from agent_checks.scanners.builtin import BuiltinScanner
from agent_checks.scanners.checkov import CheckovScanner
from agent_checks.scanners.detect_secrets import DetectSecretsScanner
from agent_checks.scanners.gitleaks import GitleaksScanner
from agent_checks.scanners.hadolint import HadolintScanner
from agent_checks.scanners.osv import OsvScanner
from agent_checks.scanners.pip_audit import PipAuditScanner
from agent_checks.scanners.semgrep import SemgrepScanner

REGISTRY: dict[str, type[Scanner]] = {
    cls.name: cls
    for cls in (
        BuiltinScanner,
        BanditScanner,
        SemgrepScanner,
        GitleaksScanner,
        DetectSecretsScanner,
        PipAuditScanner,
        OsvScanner,
        CheckovScanner,
        HadolintScanner,
    )
}

__all__ = ["REGISTRY", "ScanContext", "Scanner", "ScannerUnavailableError"]
