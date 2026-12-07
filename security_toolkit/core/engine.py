"""Run registered scanners for the selected local platform."""

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import uuid4

from ..scanners.base import Scanner
from .models import (
    CollectionStatus, CollectionUnavailable, Device, Finding, InventoryRecord,
    ScannerExecution, ScannerOutput,
)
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

    def run(
        self, platform: str, *, limitations: Sequence[str] = (),
        device: Device | None = None, policy_version: str = "",
    ) -> AssessmentResult:
        if platform not in self._scanners:
            raise ValueError(f"No scanners registered for {platform}")

        started_at = utc_timestamp()
        findings: list[Finding] = []
        failures: list[ScannerFailure] = []
        coverage: list[ScannerExecution] = []
        observations: list[InventoryRecord] = []
        all_limitations = list(limitations)
        for scanner_id, scanner in self._scanners[platform].items():
            started = utc_timestamp()
            status, limitation = CollectionStatus.COMPLETE, ""
            try:
                output = scanner.scan()
                if isinstance(output, ScannerOutput):
                    findings.extend(output.findings)
                    observations.extend(output.observations)
                    limitation = output.limitation
                    status = output.status
                    if limitation:
                        if status == CollectionStatus.COMPLETE:
                            status = CollectionStatus.PARTIAL
                        all_limitations.append(f"{scanner_id}: {limitation}")
                    if output.failure_code:
                        failures.append(ScannerFailure(scanner_id, utc_timestamp(), output.failure_code, None))
                else:
                    findings.extend(output)
            except (CollectionUnavailable, PermissionError) as error:
                status = error.status if isinstance(error, CollectionUnavailable) else CollectionStatus.UNAVAILABLE
                limitation = (
                    "The local Windows provider or command is unsupported."
                    if status == CollectionStatus.UNSUPPORTED else
                    "The local Windows source is unavailable or access was denied."
                )
                failures.append(ScannerFailure(
                    scanner_id, utc_timestamp(), type(error).__name__, getattr(error, "winerror", None),
                ))
            except Exception as error:
                status, limitation = CollectionStatus.ERROR, "Collection failed."
                # Exception messages can contain endpoint data.
                winerror = getattr(error, "winerror", None) if isinstance(error, OSError) else None
                failures.append(
                    ScannerFailure(scanner_id, utc_timestamp(), type(error).__name__, winerror)
                )
            version = getattr(scanner, "version", None)
            coverage.append(ScannerExecution(
                scanner_id, version if isinstance(version, str) and version else "1",
                started, utc_timestamp(), status, limitation,
            ))
        return AssessmentResult(
            1, platform, started_at, utc_timestamp(), findings, failures, all_limitations,
            str(uuid4()), device, policy_version, coverage, observations,
        )
