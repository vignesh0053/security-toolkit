"""Evidence and assessment models shared by platform scanners."""

from dataclasses import dataclass
from enum import StrEnum


class FindingStatus(StrEnum):
    PASS = "pass"
    FAIL = "fail"
    UNKNOWN = "unknown"


class FindingKind(StrEnum):
    CONTROL_CHECK = "control_check"
    POLICY_VIOLATION = "policy_violation"
    SUSPICIOUS_OBSERVATION = "suspicious_observation"


@dataclass(frozen=True)
class Observation:
    source: str
    collected_at: str
    observed_state: str
    evidence: dict[str, str | int]


@dataclass(frozen=True)
class Finding:
    check_id: str
    platform: str
    status: FindingStatus
    kind: FindingKind
    summary: str
    observation: Observation
