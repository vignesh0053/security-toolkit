"""Run registered scanners for the selected local platform."""

from collections.abc import Sequence
from datetime import UTC, datetime

from ..scanners.base import Scanner
from .models import Finding
from .results import AssessmentResult, ScannerFailure


def utc_timestamp() -> str:
    return datetime.now(UTC).isoformat()


class AssessmentEngine:
    def __init__(self) -> None:
        self._scanners: dict[str, dict[str, Scanner]] = {}

    def register(self, platform: str, scanner: Scanner) -> None:
        scanners = self._scanners.setdefault(platform, {})
        if scanner.scanner_id in scanners:
            raise ValueError(f"Duplicate scanner ID for {platform}: {scanner.scanner_id}")
        scanners[scanner.scanner_id] = scanner

    def run(self, platform: str, *, limitations: Sequence[str] = ()) -> AssessmentResult:
        if platform not in self._scanners:
            raise ValueError(f"No scanners registered for {platform}")

        started_at = utc_timestamp()
        findings: list[Finding] = []
        failures: list[ScannerFailure] = []
        for scanner_id, scanner in self._scanners[platform].items():
            try:
                findings.extend(scanner.scan())
            except Exception as error:
                # Exception messages can contain endpoint data.
                winerror = getattr(error, "winerror", None) if isinstance(error, OSError) else None
                failures.append(
                    ScannerFailure(scanner_id, utc_timestamp(), type(error).__name__, winerror)
                )
        return AssessmentResult(
            1, platform, started_at, utc_timestamp(), findings, failures, list(limitations)
        )
