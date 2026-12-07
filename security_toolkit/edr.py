"""Vendor-neutral local protection and alert-summary interface."""

from dataclasses import dataclass
from typing import Protocol

from .core.models import EvidenceReference, InventoryRecord, ScannerOutput


@dataclass(frozen=True)
class EDRAlert:
    detection_id: str
    timestamp: str | None
    severity: str | None
    threat_id: str | None
    reference: EvidenceReference


@dataclass(frozen=True)
class EDRSnapshot:
    connector: str
    available: bool
    health: tuple[InventoryRecord, ...]
    alerts: tuple[EDRAlert, ...]
    errors: tuple[str, ...]


class EDRConnector(Protocol):
    connector_id: str

    def collect(self) -> EDRSnapshot: ...


def defender_snapshot(output: ScannerOutput) -> tuple[EDRAlert, ...]:
    alerts = []
    for row in output.observations:
        evidence = row.observation.evidence
        if evidence.get("DetectionID") is None:
            continue
        alerts.append(EDRAlert(
            str(evidence["DetectionID"]), evidence["DetectedAt"], evidence["Severity"],
            str(evidence["ThreatID"]) if evidence["ThreatID"] is not None else None, row.reference,
        ))
    return tuple(alerts)
