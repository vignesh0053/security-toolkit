"""Operator-verified offline advisory catalog and conservative matching."""

from dataclasses import dataclass, fields
from datetime import date
from pathlib import Path
import re
import unicodedata
from urllib.parse import urlsplit

from .core.models import EvidenceReference
from .core.results import ADVISORY, ReportValidationError, decode_strict_json, validate_structure


@dataclass(frozen=True)
class Advisory:
    advisory_id: str
    product: str
    publisher: str
    references: tuple[str, ...]
    reviewed_on: str
    remediation: str
    min_inclusive: str | None = None
    max_exclusive: str | None = None
    cves: tuple[str, ...] = ()
    architecture: str | None = None
    release: str | None = None
    version_verified: bool = False
    provenance: str = ""
    limitations: str = ""


@dataclass(frozen=True)
class Vulnerability:
    advisory: Advisory
    evidence: EvidenceReference
    installed_version: str | None
    applicability: str
    confidence: str
    evaluation_gaps: tuple[str, ...] = ()


def normalized(value: str) -> str:
    return " ".join(unicodedata.normalize("NFKC", value).casefold().split())


def version(value: str | None) -> tuple[int, ...] | None:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,7}", value):
        return None
    return tuple(int(piece) for piece in value.split("."))


def compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a = left + (0,) * (width - len(left))
    b = right + (0,) * (width - len(right))
    return (a > b) - (a < b)


def load_catalog(path: Path) -> list[Advisory]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        raise ReportValidationError("Could not read the advisory catalog. Check its path and permissions.") from None
    except UnicodeError:
        raise ReportValidationError("Expected valid UTF-8 advisory catalog JSON.") from None
    payload = decode_strict_json(text, "advisory catalog")
    if not isinstance(payload, dict) or type(payload.get("schema_version")) is not int or payload["schema_version"] != 1:
        raise ReportValidationError("Expected advisory catalog schema_version 1.")
    validate_structure(payload, {"advisories": [ADVISORY]}, "catalog")

    advisories = []
    seen = set()
    supported = {field.name for field in fields(Advisory)}
    for index, row in enumerate(payload["advisories"]):
        location = f"catalog.advisories[{index}]"
        if row.keys() - supported:
            raise ReportValidationError(f"Unsupported advisory field at {location}.")
        advisory = Advisory(**dict(row, references=tuple(row["references"]), cves=tuple(row.get("cves", []))))
        if advisory.advisory_id in seen:
            raise ReportValidationError(f"Duplicate advisory identifier at {location}.advisory_id.")
        for field in ("architecture", "release"):
            value = getattr(advisory, field)
            if value is not None and not value.strip():
                raise ReportValidationError(f"Expected a nonempty selector at {location}.{field}.")
        try:
            date.fromisoformat(advisory.reviewed_on)
        except ValueError:
            raise ReportValidationError(f"Expected an ISO date at {location}.reviewed_on.") from None
        if not advisory.references:
            raise ReportValidationError(f"An HTTPS advisory reference is required at {location}.references.")
        for ref_index, reference in enumerate(advisory.references):
            try:
                url = urlsplit(reference)
                valid = url.scheme == "https" and url.hostname and url.username is None
            except ValueError:
                valid = False
            if not valid:
                raise ReportValidationError(f"Expected an HTTPS URL at {location}.references[{ref_index}].")
        if any(not re.fullmatch(r"CVE-[0-9]{4}-[0-9]{4,}", cve) for cve in advisory.cves):
            raise ReportValidationError(f"Invalid CVE identifier at {location}.cves.")
        low, high = version(advisory.min_inclusive), version(advisory.max_exclusive)
        if ((advisory.min_inclusive is not None and low is None)
                or (advisory.max_exclusive is not None and high is None)
                or (low is not None and high is not None and compare(low, high) >= 0)
                or (advisory.version_verified and low is None and high is None)):
            raise ReportValidationError(f"Invalid advisory version range at {location}.")
        seen.add(advisory.advisory_id)
        advisories.append(advisory)
    return advisories


def match(records, advisories: list[Advisory]) -> list[Vulnerability]:
    results = []
    for record in records:
        values = record.observation.evidence
        product = values.get("Name") or values.get("Caption")
        if not isinstance(product, str):
            continue
        product = normalized(product)
        publisher = values.get("Publisher", "Microsoft" if "Build" in values else None)
        publisher = normalized(publisher) if isinstance(publisher, str) else ""
        installed = values.get("Version")
        if "Build" in values:
            build, revision = values["Build"], values.get("Revision")
            installed = f"{build}.{revision}" if build is not None and type(revision) is int else None
        actual_version = version(installed)
        for advisory in advisories:
            if product != normalized(advisory.product) or (publisher and publisher != normalized(advisory.publisher)):
                continue
            gaps = []
            if not publisher:
                gaps.append("publisher_unavailable")
            if actual_version is None:
                gaps.append("version_unrecognized" if installed else "version_unavailable")
            mismatched = False
            for key, expected in (("Architecture", advisory.architecture), ("Release", advisory.release)):
                if expected:
                    actual = values.get(key)
                    if not isinstance(actual, str) or not normalized(actual):
                        gaps.append(f"{key.casefold()}_unavailable")
                    elif normalized(actual) != normalized(expected):
                        mismatched = True
            if mismatched:
                continue
            low, high = version(advisory.min_inclusive), version(advisory.max_exclusive)
            if not publisher or actual_version is None:
                applicability, confidence = "unknown", "unknown"
            elif (low and compare(actual_version, low) < 0) or (high and compare(actual_version, high) >= 0):
                continue
            elif advisory.version_verified and not gaps and not advisory.limitations.strip():
                applicability, confidence = "applicable", "high"
            else:
                applicability, confidence = "potentially_applicable", "low"
            results.append(Vulnerability(advisory, record.reference, installed, applicability, confidence, tuple(gaps)))
    return results
