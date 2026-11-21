"""Structured assessment results and sanitized scanner failures."""

from dataclasses import dataclass

from .models import Finding


@dataclass(frozen=True)
class ScannerFailure:
    scanner_id: str
    occurred_at: str
    error_type: str
    winerror: int | None


@dataclass(frozen=True)
class AssessmentResult:
    schema_version: int
    platform: str
    started_at: str
    finished_at: str
    findings: list[Finding]
    scanner_failures: list[ScannerFailure]
    limitations: list[str]
