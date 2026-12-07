"""Local SQLite assessment history and remediation records."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
import json
import os
import re
import sqlite3
import stat
from tempfile import mkstemp

from .core.engine import utc_timestamp
from .core.models import evidence_matches, has_timestamp_offset, is_complete_observation, observations_match
from .core.results import decode_report, reference_key, validate_report

ACCOUNT_SCOPED_SCANNERS = frozenset({
    "windows.persistence.registry", "windows.persistence.folders",
    "windows.persistence.tasks", "windows.processes", "windows.software.uninstall",
})


class StorageInputError(ValueError):
    """A safe diagnostic about a database or comparison input."""


def write_private(path: Path, data: bytes) -> None:
    fd, temporary_name = mkstemp(prefix=".security-toolkit-", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        try:
            with os.fdopen(fd, "wb", closefd=False) as target:
                if target.write(data) != len(data):
                    raise OSError("Short report write")
                target.flush()
                os.fsync(fd)
        finally:
            os.close(fd)
        # A hard link installs the closed file atomically and fails if the name is in use.
        os.link(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def database_size(path: Path) -> int | None:
    if path.is_symlink():
        raise StorageInputError("Database path must be a regular file")
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode):
        raise StorageInputError("Database path must be a regular file")
    return info.st_size


SCHEMA = (
    """CREATE TABLE IF NOT EXISTS runs (
        scan_id TEXT PRIMARY KEY, device_id TEXT NOT NULL,
        started_at TEXT NOT NULL, payload TEXT NOT NULL
    )""",
    "CREATE INDEX IF NOT EXISTS runs_device ON runs(device_id, started_at)",
    """CREATE TABLE IF NOT EXISTS remediation (
        scan_id TEXT NOT NULL REFERENCES runs(scan_id), finding_key TEXT NOT NULL,
        status TEXT NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (scan_id, finding_key)
    )""",
    "CREATE TABLE IF NOT EXISTS catalog (id INTEGER PRIMARY KEY CHECK(id = 1), payload TEXT NOT NULL)",
)


@contextmanager
def database(path: Path, *, read_only: bool = False, create: bool = True):
    size = database_size(path)
    can_initialize = create and not read_only
    if size is None:
        if not can_initialize:
            raise StorageInputError("Assessment database must already exist")
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        except FileExistsError:
            size = database_size(path)
        else:
            os.close(fd)
            size = 0
    mode = "ro" if read_only else "rw"
    connection = sqlite3.connect(path.resolve().as_uri() + f"?mode={mode}", uri=True, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        if read_only:
            yield connection
            return
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("BEGIN")
        try:
            if can_initialize and size == 0:
                for statement in SCHEMA:
                    connection.execute(statement)
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
    finally:
        connection.close()


def save_run(connection, report):
    connection.execute(
        "INSERT INTO runs VALUES (?, ?, ?, ?)",
        (report["scan_id"], report["device"]["identifier"], report["started_at"],
         json.dumps(report, allow_nan=False)),
    )


def get_run(connection, scan_id):
    row = connection.execute("SELECT payload FROM runs WHERE scan_id = ?", (scan_id,)).fetchone()
    if row is None:
        raise StorageInputError("Assessment ID not found")
    report = decode_report(row["payload"])
    inherited = {
        item["finding_key"]: item
        for item in (report.get("history") or {}).get("remediation_tracking", [])
    }
    inherited.update((item["finding_key"], item) for item in report.get("remediation_tracking", []))
    inherited.update((row["finding_key"], dict(row)) for row in connection.execute(
        "SELECT finding_key, status, updated_at FROM remediation WHERE scan_id = ? ORDER BY finding_key",
        (scan_id,),
    ))
    report["remediation_tracking"] = [inherited[key] for key in sorted(inherited)]
    validate_report(report)
    return report


def previous_run(connection, report):
    row = connection.execute(
        """SELECT scan_id FROM runs WHERE device_id = ? AND started_at < ?
           ORDER BY started_at DESC, scan_id DESC LIMIT 1""",
        (report["device"]["identifier"], report["started_at"]),
    ).fetchone()
    return get_run(connection, row["scan_id"]) if row else None


def list_runs(connection):
    return [dict(row) for row in connection.execute(
        "SELECT scan_id, device_id, started_at FROM runs ORDER BY started_at DESC, scan_id"
    )]


def finding_key(finding):
    reference = finding.get("reference") or {}
    return "/".join((finding["check_id"], reference.get("record_id", ""))).rstrip("/")


def track(connection, scan_id, key, status):
    report = get_run(connection, scan_id)
    keys = {finding_key(item) for item in report["findings"]}
    keys.update(item["finding_key"] for item in (report.get("history") or {}).get("unresolved", []))
    if key not in keys:
        raise StorageInputError("Finding key not found in assessment")
    connection.execute(
        """INSERT INTO remediation VALUES (?, ?, ?, ?)
           ON CONFLICT(scan_id, finding_key) DO UPDATE SET
           status=excluded.status, updated_at=excluded.updated_at""",
        (scan_id, key, status, utc_timestamp()),
    )


def import_catalog(connection, advisories):
    payload = json.dumps([asdict(advisory) for advisory in advisories])
    connection.execute("INSERT OR REPLACE INTO catalog VALUES (1, ?)", (payload,))


def get_catalog(connection):
    from .advisories import Advisory

    row = connection.execute("SELECT payload FROM catalog WHERE id = 1").fetchone()
    if not row:
        return None
    return [Advisory(**item) for item in json.loads(row["payload"])]


def compare_runs(before, after):
    if before.get("device") != after.get("device") or not after.get("device"):
        raise StorageInputError("History comparisons require the same device identifier")
    if before.get("schema_version") != after.get("schema_version") or after.get("schema_version") != 2:
        raise StorageInputError("History comparisons require the same supported assessment schema")
    if datetime.fromisoformat(before["started_at"]) >= datetime.fromisoformat(after["started_at"]):
        raise StorageInputError("The baseline must precede the later scan")
    old, old_ambiguous = _inventory(before)
    new, new_ambiguous = _inventory(after)
    ambiguous = old_ambiguous | new_ambiguous
    old_coverage = _coverage(before)
    new_coverage = _coverage(after)
    contradictory = _contradictory_references(before, old) | _contradictory_references(after, new)
    scope = before.get("collection_scope")
    account_scope_matches = (
        isinstance(scope, str) and bool(scope.strip()) and scope == after.get("collection_scope")
    )
    changed_versions = {
        scanner for scanner in old_coverage.keys() & new_coverage.keys()
        if not old_coverage[scanner].get("version")
        or old_coverage[scanner].get("version") != new_coverage[scanner].get("version")
    }
    changes = []
    for key in sorted(old.keys() | new.keys()):
        scanner, record_id = key
        first, second = old.get(key), new.get(key)
        if scanner in changed_versions:
            continue
        old_complete = old_coverage.get(scanner, {}).get("status") == "complete"
        new_complete = new_coverage.get(scanner, {}).get("status") == "complete"
        if first is not None and second is not None and evidence_matches(first["evidence"], second["evidence"]):
            continue
        identity_ambiguous = _identity_group(key) in ambiguous
        if identity_ambiguous:
            # An ordinal labels output within one scan. It does not pair duplicate records.
            state, first, second = "unverified", None, None
        elif scanner in ACCOUNT_SCOPED_SCANNERS and not account_scope_matches:
            state = "unverified"
        elif key in contradictory or not new_complete:
            state = "unverified"
        elif first is not None and second is not None:
            state = ("changed" if old_complete and all(map(is_complete_observation, (first, second)))
                     else "unverified")
        elif first is None:
            if scanner not in old_coverage:
                continue
            if not is_complete_observation(second):
                state = "unverified"
            else:
                state = ("newly_observed" if old_complete
                         else "first_observed_after_incomplete")
        else:
            state = ("no_longer_observed" if old_complete and is_complete_observation(first)
                     else "unverified")
        change = {"scanner_id": scanner, "record_id": record_id, "change": state,
                  "before": first, "after": second}
        if identity_ambiguous:
            change["identity_ambiguous"] = True
        changes.append(change)

    unresolved = []
    current = {finding_key(item): item for item in after.get("findings", [])}
    baseline_findings = {finding_key(item): item for item in before.get("findings", [])
                         if item["status"] in ("fail", "needs_review")}
    prior = {
        item["finding_key"]: item["previous_status"]
        for item in (before.get("history") or {}).get("unresolved", [])
    }
    prior.update((key, item["status"]) for key, item in baseline_findings.items())
    old_finding_counts = Counter(finding_key(item) for item in before.get("findings", []))
    new_finding_counts = Counter(finding_key(item) for item in after.get("findings", []))
    policy_matches = all(
        isinstance(before.get(field), str) and bool(before[field].strip())
        and before[field] == after.get(field)
        for field in ("policy_version", "policy_digest")
    )
    for key, previous_status in sorted(prior.items()):
        replacement = current.get(key) or {}
        reference = replacement.get("reference") or {}
        scanner = reference.get("scanner_id")
        evidence_key = (scanner, reference.get("record_id"))
        status = replacement.get("status", "unverified")
        compatible = (
            policy_matches and scanner not in changed_versions
            and (scanner not in ACCOUNT_SCOPED_SCANNERS or account_scope_matches)
            and _identity_group(evidence_key) not in ambiguous
            and evidence_key not in contradictory
            and old_finding_counts[key] <= 1 and new_finding_counts[key] <= 1
        )
        if status == "pass":
            baseline = baseline_findings.get(key, {})
            if (
                compatible and baseline.get("reference") == reference
                and old_coverage.get(scanner, {}).get("status") == "complete"
                and new_coverage.get(scanner, {}).get("status") == "complete"
                and is_complete_observation(old.get(evidence_key))
                and is_complete_observation(new.get(evidence_key))
                and is_complete_observation(baseline.get("observation"))
                and is_complete_observation(replacement.get("observation"))
            ):
                continue
            status = "unverified"
        elif not compatible:
            status = "unverified"
        unresolved.append({"finding_key": key, "previous_status": previous_status, "current_status": status})
    pending = {item["finding_key"] for item in unresolved}
    previous_tracking = dict(
        (item["finding_key"], item) for item in (before.get("history") or {}).get("remediation_tracking", [])
    )
    previous_tracking.update((item["finding_key"], item) for item in before.get("remediation_tracking", []))
    tracking = [previous_tracking[key] for key in sorted(pending & previous_tracking.keys())]
    return {"before": before["scan_id"], "after": after["scan_id"], "changes": changes,
            "unresolved": unresolved, "incompatible_scanners": sorted(changed_versions),
            "remediation_tracking": tracking}


def _coverage(report):
    coverage = {}
    failed = {item["scanner_id"] for item in report.get("scanner_failures", [])}
    for entry in report.get("coverage", []):
        scanner = entry["scanner_id"]
        if scanner in coverage or (scanner in failed and entry["status"] == "complete"):
            coverage[scanner] = dict(coverage.get(scanner, entry), status="error")
        else:
            coverage[scanner] = entry
    return coverage


def _contradictory_references(report, observations):
    contradictory = set()
    for finding in report.get("findings", []):
        reference = finding.get("reference")
        if reference is not None:
            key = reference_key(reference)
            if not observations_match(finding.get("observation"), observations.get(key)):
                contradictory.add(key)
    return contradictory


INVENTORY_ID = re.compile(r"([0-9a-f]{24})-([1-9][0-9]*)")


def _identity_group(key):
    scanner, record_id = key
    match = INVENTORY_ID.fullmatch(record_id) if isinstance(record_id, str) else None
    return scanner, match[1] if match else record_id


def _inventory(report):
    records, groups, ambiguous = {}, Counter(), set()
    coverage = _coverage(report)
    for row in report.get("observations", []):
        key = reference_key(row["reference"])
        group = _identity_group(key)
        observation = row["observation"]
        evidence = observation["evidence"]
        groups[group] += 1
        records[key] = observation
        version = coverage.get(key[0], {}).get("version")
        legacy = (version in (None, "1", "2")
                  or version == "3" and key[0] in ("windows.processes", "windows.persistence.folders"))
        ordinal = INVENTORY_ID.fullmatch(key[1]) if isinstance(key[1], str) else None
        # Legacy snapshots did not record whether normalization removed information.
        visibly_normalized = legacy and ordinal and any(
            isinstance(value, str) and ("[profile]" in value or len(value) >= 2048)
            for value in evidence.values()
        )
        if (evidence.get("IdentityStatus")
                or ordinal and ordinal[2] != "1"
                or visibly_normalized
                or key[0] == "windows.processes" and not has_timestamp_offset(evidence.get("Created"))):
            ambiguous.add(group)
    return records, ambiguous | {group for group, count in groups.items() if count > 1}
