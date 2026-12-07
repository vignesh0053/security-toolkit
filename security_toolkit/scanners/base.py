"""Common interface for local platform scanners."""

from typing import Protocol

from ..core.models import Finding, ScannerOutput


class Scanner(Protocol):
    @property
    def scanner_id(self) -> str: ...

    def scan(self) -> list[Finding] | ScannerOutput: ...
