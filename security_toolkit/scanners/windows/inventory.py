"""Normalize collector output and run deterministic assessment rules."""

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, replace
import hashlib
import json
import re

from ...core.engine import utc_timestamp
from ...core.models import (
    CollectionStatus, EvidenceReference, Finding, FindingKind, FindingStatus, InventoryRecord,
    Observation, ScannerOutput, collection_error_code,
)
from . import powershell


def normalize(value):
    if isinstance(value, str):
        value = re.sub(r"(?i)([\\/](?:users|documents and settings)[\\/])[^\\/]+",
                       r"\1[profile]", value)
        return "".join(c for c in value[:2048] if c.isprintable())
    return value if type(value) in (int, bool) else None


@dataclass(frozen=True)
class InventoryScanner:
    scanner_id: str
    source: str
    query: str
    fields: tuple[str, ...]
    identity: tuple[str, ...]
    evaluate: Callable[[InventoryRecord], list[Finding]] | None = None
    limitation: str = ""
    require_rows: bool = False
    version: str = "3"
    timeout: int = 45
    required: tuple[tuple[str, type], ...] = ()
    expected: tuple[str, tuple[str, ...]] | None = None
    row_requirements: Callable[[dict], tuple[tuple[str, type], ...]] | None = None
    empty_not_applicable: bool = False
    validators: tuple[tuple[str, Callable[..., bool]], ...] = ()
    row_error: Callable[[dict], str | None] | None = None

    def scan(self) -> ScannerOutput:
        now = utc_timestamp()
        records, findings = [], []
        interruption = None
        try:
            rows = powershell.collect(self.query, timeout=self.timeout)
        except powershell.CollectionInterrupted as error:
            interruption = error
            rows = error.rows
        candidates = []
        for row in rows:
            values = {key: normalize(row.get(key)) for key in self.fields}
            if "CollectionError" in values:
                values["CollectionError"] = collection_error_code(row.get("CollectionError"))
            if self.row_error:
                values["CollectionError"] = self.row_error(values)
            raw_identity = [row.get(key) for key in self.identity]
            identity = [normalize(value) for value in raw_identity]
            if all(value is None for value in identity) and all(value is None for value in values.values()):
                continue
            requirements = self.required + (self.row_requirements(values) if self.row_requirements else ())
            missing = [
                key for key, kind in requirements
                if type(values.get(key)) is not kind
                or (kind is str and not values[key].strip())
            ]
            missing.extend(
                key for key, valid in self.validators
                if values.get(key) is not None and key not in missing and not valid(values[key])
            )
            if missing:
                values["UnavailableFields"] = ", ".join(sorted(set(missing)))
                for key in missing:
                    values[key] = None
            if any(value is None or isinstance(value, str) and not value.strip() or key in missing
                   for key, value in zip(self.identity, identity)):
                values["IdentityStatus"] = "incomplete"
            elif identity != raw_identity:
                values["IdentityStatus"] = "ambiguous"
            identity_key = json.dumps(identity)
            digest = hashlib.sha256(identity_key.encode()).hexdigest()[:24]
            candidates.append((identity_key, json.dumps(values, sort_keys=True), digest, values))
        totals = Counter(digest for _, _, digest, _ in candidates)
        seen = Counter()
        for _, _, digest, values in sorted(candidates, key=lambda item: item[:2]):
            if totals[digest] > 1:
                values.setdefault("IdentityStatus", "ambiguous")
            seen[digest] += 1
            reference = EvidenceReference(self.scanner_id, f"{digest}-{seen[digest]}")
            incomplete = any(values.get(key) for key in ("CollectionError", "UnavailableFields", "IdentityStatus"))
            state = "partial" if incomplete else "observed"
            record = InventoryRecord(reference, Observation(self.source, now, state, values))
            records.append(record)
            if self.evaluate:
                findings.extend(self.evaluate(record))
        if interruption is not None and not records:
            return ScannerOutput([], [], interruption.limitation, interruption.status, interruption.reason)
        if self.empty_not_applicable and not rows:
            return ScannerOutput([], [], "No explicit values were configured in this source.",
                                 CollectionStatus.NOT_APPLICABLE)
        limitation = self.limitation
        errors = {
            record.observation.evidence["CollectionError"] for record in records
            if record.observation.evidence.get("CollectionError")
        }
        if errors:
            limitation = f"Collection limitations ({', '.join(sorted(errors))}). " + limitation
        if any(record.observation.evidence.get("IdentityStatus") for record in records):
            limitation = "Some inventory identities were incomplete or ambiguous. " + limitation
        if self.expected:
            field, expected = self.expected
            present = {str(record.observation.evidence.get(field)).casefold() for record in records}
            missing = [value for value in expected if value.casefold() not in present]
            if missing:
                limitation = f"Missing expected {field}: {', '.join(missing)}. " + limitation
        if (
            len(rows) != len(records) or (self.require_rows and not records)
            or any(item.status == FindingStatus.UNKNOWN for item in findings)
            or any(record.observation.observed_state == "partial" for record in records)
        ):
            limitation = "Some records or required fields were unavailable. " + limitation
        if interruption is not None:
            limitation = f"{interruption.limitation} {limitation}"
        if limitation.strip():
            findings = [
                replace(item, status=FindingStatus.UNKNOWN, confidence="unknown",
                        limitation="Collection was incomplete for this check.")
                if item.status == FindingStatus.PASS else item
                for item in findings
            ]
            return ScannerOutput(findings, records, limitation.strip(), CollectionStatus.PARTIAL,
                                 interruption.reason if interruption else None)
        return ScannerOutput(findings, records)


def finding(
    record: InventoryRecord, name: str, status: FindingStatus, summary: str,
    *, severity: str = "unrated", remediation: str = "",
    kind: FindingKind = FindingKind.CONTROL_CHECK,
) -> Finding:
    return Finding(
        f"{record.reference.scanner_id}.{name}", "windows", status, kind, summary,
        record.observation, severity,
        "unknown" if status in (FindingStatus.UNKNOWN, FindingStatus.NEEDS_REVIEW) else "high",
        remediation, record.reference,
        ("Some evidence could not be confirmed."
         if status == FindingStatus.UNKNOWN or record.observation.observed_state == "partial" else ""),
    )


def require_true(record, name, value, *, required, remediation):
    if not required:
        status = FindingStatus.NOT_APPLICABLE
    elif type(value) is not bool:
        status = FindingStatus.UNKNOWN
    else:
        status = FindingStatus.PASS if value else FindingStatus.FAIL
    return finding(
        record, name, status, name.replace("_", " ").capitalize(),
        severity="medium" if status == FindingStatus.FAIL else "unrated",
        remediation=remediation if status == FindingStatus.FAIL else "",
        kind=FindingKind.POLICY_VIOLATION,
    )
