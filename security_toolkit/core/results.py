"""Structured assessment results and sanitized scanner failures."""

from dataclasses import dataclass, field
import json
import math

from .models import (
    CollectionStatus, Device, Finding, FindingKind, FindingStatus, InventoryRecord,
    ScannerExecution, evidence_matches, has_timestamp_offset, is_complete_observation, observations_match,
)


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
    scan_id: str = ""
    device: Device | None = None
    policy_version: str = ""
    coverage: list[ScannerExecution] = field(default_factory=list)
    observations: list[InventoryRecord] = field(default_factory=list)


class ReportValidationError(ValueError):
    """A diagnostic built only from known schema fields."""


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _count(value):
    return type(value) is int and value >= 0


def _evidence(value):
    return isinstance(value, dict) and all(
        _text(key) and type(item) in (str, int, bool, type(None))
        for key, item in value.items()
    )


def _counts(value):
    return isinstance(value, dict) and all(_text(key) and _count(count) for key, count in value.items())


def _inventory_coverage(value):
    return isinstance(value, dict) and all(
        _text(key) and isinstance(status, str) and status in CollectionStatus
        for key, status in value.items()
    )


def validate_structure(value, schema, path):
    """Check required fields, optional fields (?), arrays and allowed values."""
    if isinstance(schema, dict):
        if value is None and None in schema:
            return
        if not isinstance(value, dict):
            raise ReportValidationError(f"Expected an object at {path}.")
        for field, rule in schema.items():
            if field is None:
                continue
            key = field.removesuffix("?")
            if key in value:
                validate_structure(value[key], rule, f"{path}.{key}")
            elif field == key:
                raise ReportValidationError(f"Missing required field {path}.{key}.")
        return
    if isinstance(schema, list):
        # In-memory reports also contain tuples from dataclasses.asdict.
        if not isinstance(value, (list, tuple)):
            raise ReportValidationError(f"Expected an array at {path}.")
        for index, item in enumerate(value):
            validate_structure(item, schema[0], f"{path}[{index}]")
        return
    if isinstance(schema, tuple):
        valid = any(isinstance(value, type(option)) and value == option for option in schema)
    elif isinstance(schema, type):
        valid = type(value) is schema
    else:
        valid = schema(value)
    if not valid:
        raise ReportValidationError(f"Invalid value at {path}.")


def _nullable_text(value):
    return value is None or isinstance(value, str)


REFERENCE = {"scanner_id": _text, "record_id": _text}
OBSERVATION = {
    "source": _text, "collected_at": has_timestamp_offset,
    "observed_state": _text, "evidence": _evidence,
}
FINDING_STATUSES = tuple(str(status) for status in FindingStatus)
FINDING = {
    "check_id": _text, "platform": _text, "status": FINDING_STATUSES,
    "kind": tuple(str(kind) for kind in FindingKind), "summary": _text,
    "observation": OBSERVATION, "severity?": _text, "confidence?": _text,
    "remediation?": str, "limitation?": str, "reference?": {None: None, **REFERENCE},
}
COVERAGE = {
    "scanner_id": _text, "version": _text, "started_at": has_timestamp_offset,
    "finished_at": has_timestamp_offset, "status": tuple(str(status) for status in CollectionStatus),
    "limitation?": str,
}
FAILURE = {
    "scanner_id": _text, "occurred_at": has_timestamp_offset, "error_type": _text,
    "winerror?": lambda value: value is None or type(value) is int,
}
TRACKING = {
    "finding_key": _text, "status": ("open", "in_progress", "addressed", "accepted"),
    "updated_at": has_timestamp_offset,
}
HISTORY = {
    "before": _text, "after": _text,
    "changes": [{
        **REFERENCE, "change": ("changed", "newly_observed", "first_observed_after_incomplete",
                               "no_longer_observed", "unverified"),
        "before": {None: None, **OBSERVATION}, "after": {None: None, **OBSERVATION},
        "identity_ambiguous?": bool,
    }],
    "unresolved": [{
        "finding_key": _text, "previous_status": ("fail", "needs_review"),
        "current_status": tuple(status for status in FINDING_STATUSES if status != "pass") + ("unverified",),
    }],
    "incompatible_scanners?": [_text], "remediation_tracking?": [TRACKING],
}
CATALOG_REVIEW = {
    "advisory_id": _text, "reviewed_on": _text, "references": [_text],
    "provenance?": str, "limitations?": str, "version_verified?": bool,
}
ADVISORY = {
    **CATALOG_REVIEW, "product": _text, "publisher": _text, "remediation": _text,
    "cves?": [_text], "min_inclusive?": _nullable_text, "max_exclusive?": _nullable_text,
    "architecture?": _nullable_text, "release?": _nullable_text,
}
ASSESSMENT_FIELDS = {
    "platform": _text, "started_at": has_timestamp_offset, "finished_at": has_timestamp_offset,
    "scanner_failures": [FAILURE], "limitations": [_text],
}
V2_FIELDS = {
    "scan_id": _text, "device": {"identifier": _text}, "policy_version": _text,
    "coverage": [COVERAGE], "observations": [{"reference": REFERENCE, "observation": OBSERVATION}],
}
REPORT_DETAILS = {
    "modules?": [_text], "collection_scope?": _text, "toolkit_version?": _text, "policy_digest?": _text,
    "history?": {None: None, **HISTORY}, "remediation_tracking?": [TRACKING],
    "vulnerabilities?": [{
        "advisory": ADVISORY, "evidence": REFERENCE, "installed_version?": _nullable_text,
        "applicability": ("applicable", "potentially_applicable", "unknown"),
        "confidence": _text, "evaluation_gaps?": [_text],
    }],
    "advisory_assessment?": {
        "status": ("evaluated", "partial", "unknown"), "catalog_entries": _count,
        "inventory_records": _count, "inventory_coverage?": _inventory_coverage,
        "applicability_counts?": _counts, "unevaluable_candidates?": _count,
        "evaluation_gap_counts?": _counts, "limitation?": str,
        "catalog_reviews?": [CATALOG_REVIEW],
    },
    "edr_alerts?": [{
        "detection_id": _text, "timestamp?": _nullable_text, "severity?": _nullable_text,
        "threat_id?": _nullable_text, "reference": REFERENCE,
    }],
    "edr_connector?": {"connector_id": _text, "sources": [COVERAGE]},
}


def _validate_unique(rows, identity, path):
    keys = {identity(row) for row in rows}
    if len(keys) != len(rows):
        raise ReportValidationError(f"Duplicate record identifiers at {path}.")


def reference_key(reference):
    return reference["scanner_id"], reference["record_id"]


def _validate_references(report):
    coverage = {row["scanner_id"]: row["status"] for row in report["coverage"]}
    observations = {reference_key(row["reference"]): row["observation"] for row in report["observations"]}
    for index, failure in enumerate(report["scanner_failures"]):
        if coverage.get(failure["scanner_id"]) == "complete":
            raise ReportValidationError(f"Conflicting scanner coverage at assessment.scanner_failures[{index}].")

    def referenced_observation(reference, path):
        key = reference_key(reference)
        if key not in observations:
            raise ReportValidationError(f"Missing referenced observation at {path}.")
        if key[0] not in coverage:
            raise ReportValidationError(f"Missing scanner coverage for reference at {path}.")
        return observations[key]

    referenced_findings = [item for item in report["findings"] if item.get("reference") is not None]
    _validate_unique(referenced_findings, lambda item: (item["check_id"], reference_key(item["reference"])),
                     "assessment.findings")
    for index, finding in enumerate(report["findings"]):
        reference = finding.get("reference")
        if reference is None:
            continue
        path = f"assessment.findings[{index}].reference"
        observation = referenced_observation(reference, path)
        if not observations_match(finding["observation"], observation):
            raise ReportValidationError(f"Contradictory finding and inventory evidence at {path}.")
        if finding["status"] == "pass" and (
            coverage[reference["scanner_id"]] != "complete" or not is_complete_observation(observation)
        ):
            raise ReportValidationError(f"Insufficient evidence for a passing finding at {path}.")

    for field, reference_field in (("vulnerabilities", "evidence"), ("edr_alerts", "reference")):
        for index, item in enumerate(report.get(field, [])):
            referenced_observation(item[reference_field], f"assessment.{field}[{index}].{reference_field}")


def validate_report(report):
    """Validate supported individual assessments without rewriting their evidence."""
    if not isinstance(report, dict) or report.get("report_type") == "aggregate":
        raise ReportValidationError("Expected an individual assessment JSON object.")
    version = report.get("schema_version")
    if type(version) is not int or version not in (1, 2):
        raise ReportValidationError("Expected assessment schema_version 1 or 2.")
    fields = ASSESSMENT_FIELDS | V2_FIELDS
    if version == 1:
        # Earlier report imports accepted a schema version and findings alone.
        fields = {f"{key}?": rule for key, rule in fields.items()}
    validate_structure(report, {"findings": [FINDING], **fields, **REPORT_DETAILS}, "assessment")
    _validate_unique(report.get("coverage", []), lambda row: row["scanner_id"], "assessment.coverage")
    _validate_unique(report.get("observations", []), lambda row: reference_key(row["reference"]),
                     "assessment.observations")
    _validate_unique(report.get("remediation_tracking", []), lambda row: row["finding_key"],
                     "assessment.remediation_tracking")
    for index, finding in enumerate(report["findings"]):
        observation = finding["observation"]
        if any(value is not None and value != "" for value in observation["evidence"].values()):
            continue
        if (observation["observed_state"] != "unavailable"
                or finding["status"] not in ("unknown", "error", "not_applicable")
                or version == 2 and not finding.get("limitation")):
            raise ReportValidationError(f"No usable evidence at assessment.findings[{index}].observation.")
    if version == 2:
        _validate_references(report)
    history = report.get("history")
    if history is None:
        return
    if history["before"] == history["after"] or (
        version == 2 and history["after"] != report["scan_id"]
    ):
        raise ReportValidationError("Invalid scan identifiers at assessment.history.")
    _validate_unique(history["changes"], reference_key, "assessment.history.changes")
    for field in ("unresolved", "remediation_tracking"):
        _validate_unique(history.get(field, []), lambda row: row["finding_key"], f"assessment.history.{field}")
    for index, change in enumerate(history["changes"]):
        before, after = change["before"], change["after"]
        state = change["change"]
        if change.get("identity_ambiguous"):
            valid = state == "unverified" and before is None and after is None
        elif state == "changed":
            valid = (is_complete_observation(before) and is_complete_observation(after)
                     and not evidence_matches(before["evidence"], after["evidence"]))
        elif state == "no_longer_observed":
            valid = is_complete_observation(before) and after is None
        elif state in ("newly_observed", "first_observed_after_incomplete"):
            valid = before is None and is_complete_observation(after)
        else:
            valid = before is not None or after is not None
        if not valid:
            raise ReportValidationError(f"Inconsistent evidence at assessment.history.changes[{index}].")


def decode_strict_json(payload, document):
    def object_from_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ReportValidationError(f"Duplicate object fields in {document} JSON.")
        return result

    def reject_constant(_value):
        raise ReportValidationError(f"Non-finite number in {document} JSON.")

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            reject_constant(value)
        return number

    try:
        return json.loads(payload, object_pairs_hook=object_from_pairs,
                            parse_constant=reject_constant, parse_float=finite_float)
    except ReportValidationError:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise ReportValidationError(f"Expected valid UTF-8 {document} JSON.") from None


def _qualify_recorded_changes(report):
    """Retain older comparison evidence while checking its available current side."""
    history = report.get("history")
    if report["schema_version"] != 2 or history is None:
        return
    complete = {row["scanner_id"] for row in report["coverage"] if row["status"] == "complete"}
    observations = {reference_key(row["reference"]): row["observation"] for row in report["observations"]}
    for change in history["changes"]:
        if change["change"] == "unverified":
            continue
        key = reference_key(change)
        current = observations.get(key)
        current_matches = (current is None if change["after"] is None
                           else observations_match(change["after"], current))
        if key[0] not in complete or not current_matches:
            change["change"] = "unverified"


def decode_report(payload):
    report = decode_strict_json(payload, "assessment")
    validate_report(report)
    _qualify_recorded_changes(report)
    return report
