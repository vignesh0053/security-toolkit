"""Evidence and assessment models shared by platform scanners."""

from dataclasses import dataclass
from enum import StrEnum
from datetime import datetime


class FindingStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"
    ERROR = "error"
    NOT_APPLICABLE = "not_applicable"
    NEEDS_REVIEW = "needs_review"


class CollectionStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    ERROR = "error"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


class CollectionUnavailable(Exception):
    def __init__(self, status: CollectionStatus):
        self.status = status
        super().__init__(status.value)


COLLECTION_ERROR_CODES = frozenset({
    "embedded_certificate_unavailable", "missing_path", "nonlocal_drive",
    "path_unavailable", "redirected_startup_path", "reparse_point",
    "severity_source_unavailable", "signature_metadata_unavailable",
    "startup_path_unavailable", "startup_reparse_entry", "task_action_details_unavailable",
    "unexpected_path_type", "unsafe_path", "unsupported_task_action", "unverified_drive",
})


def collection_error_code(value):
    if not value:
        return None
    return value if isinstance(value, str) and value in COLLECTION_ERROR_CODES else "collection_unavailable"


def has_timestamp_offset(value):
    if not isinstance(value, str):
        return False
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except ValueError:
        return False


def is_complete_observation(observation):
    if not observation:
        return False
    evidence = observation.get("evidence") or {}
    return (
        observation.get("observed_state") in {"observed", "running", "stopped", "paused", "absent"}
        and not evidence.get("CollectionError")
        and not evidence.get("UnavailableFields")
        and not evidence.get("IdentityStatus")
        and any(value is not None and value != "" for value in evidence.values())
    )


def evidence_matches(first, second):
    return first.keys() == second.keys() and all(
        type(value) is type(second[key]) and value == second[key]
        for key, value in first.items()
    )


def observations_match(first, second):
    """Compare the recorded fields without re-evaluating the finding."""
    return (
        first is not None and second is not None
        and all(first.get(key) == second.get(key) for key in ("source", "collected_at", "observed_state"))
        and evidence_matches(first["evidence"], second["evidence"])
    )


class FindingKind(StrEnum):
    CONTROL_CHECK = "control_check"
    POLICY_VIOLATION = "policy_violation"
    SUSPICIOUS_OBSERVATION = "suspicious_observation"


@dataclass(frozen=True)
class Device:
    identifier: str


@dataclass(frozen=True)
class EvidenceReference:
    scanner_id: str
    record_id: str


@dataclass(frozen=True)
class Observation:
    source: str
    collected_at: str
    observed_state: str
    evidence: dict[str, str | int | bool | None]

    def __post_init__(self):
        if not all(isinstance(value, str) and value.strip() for value in (
            self.source, self.collected_at, self.observed_state,
        )):
            raise ValueError("Observation source, timestamp and state are required")
        if not has_timestamp_offset(self.collected_at):
            raise ValueError("Observation timestamp must include a UTC offset")
        if not isinstance(self.evidence, dict) or any(
            not isinstance(key, str) or not key.strip()
            or type(value) not in (str, int, bool, type(None))
            for key, value in self.evidence.items()
        ):
            raise ValueError("Invalid observation evidence")


@dataclass(frozen=True)
class Finding:
    check_id: str
    platform: str
    status: FindingStatus
    kind: FindingKind
    summary: str
    observation: Observation
    severity: str = "unrated"
    confidence: str = "unknown"
    remediation: str = ""
    reference: EvidenceReference | None = None
    limitation: str = ""

    def __post_init__(self):
        if not all(isinstance(value, str) and value.strip() for value in (
            self.check_id, self.platform, self.summary,
        )):
            raise ValueError("Finding identifier, platform and summary are required")
        FindingStatus(self.status)
        FindingKind(self.kind)
        if not isinstance(self.observation, Observation):
            raise ValueError("Finding must have an observation")
        if not any(value is not None and value != "" for value in self.observation.evidence.values()):
            if (self.observation.observed_state != "unavailable" or not self.limitation
                    or self.status not in (FindingStatus.UNKNOWN, FindingStatus.ERROR, FindingStatus.NOT_APPLICABLE)):
                raise ValueError("Finding requires evidence or an explicit unavailable state and limitation")


@dataclass(frozen=True)
class InventoryRecord:
    reference: EvidenceReference
    observation: Observation


@dataclass(frozen=True)
class ScannerExecution:
    scanner_id: str
    version: str
    started_at: str
    finished_at: str
    status: str
    limitation: str = ""


@dataclass
class ScannerOutput:
    findings: list[Finding]
    observations: list[InventoryRecord]
    limitation: str = ""
    status: CollectionStatus = CollectionStatus.COMPLETE
    failure_code: str | None = None
