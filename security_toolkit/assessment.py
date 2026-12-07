"""Wire the Windows V1 modules into a local assessment."""

from collections import Counter
from dataclasses import asdict, replace
import hashlib
import json

from . import __version__
from .advisories import match
from .core.engine import AssessmentEngine
from .core.models import Device, EvidenceReference, InventoryRecord, ScannerOutput
from .edr import defender_snapshot
from .scanners.windows import edr, network, persistence, posture, processes, software
from .scanners.windows.defender import DefenderScanner

MODULES = ("posture", "processes", "persistence", "network", "vulnerability", "edr")

LIMITATIONS = (
    "Collection is a point-in-time sample under the current Windows account. "
    "Windows edition, elevation and installed components affect coverage.",
    "Update inventory includes locally reported CBS hotfixes and OS build. "
    "Missing updates and current servicing eligibility require separate verification.",
    "Software inventory covers uninstall registry records for the machine and current user. "
    "Other users, MSIX, portable software and some install methods are outside this source.",
    "Process signature metadata describes embedded certificates when accessible. "
    "Catalog signatures, trust, certificate revocation and publisher authenticity are unverified.",
    "Startup coverage excludes unloaded profiles, redirected folders and shortcut targets. "
    "Task and service executable references omit arguments.",
    "Network evidence is local endpoint metadata. Reachability, peer addresses and traffic are outside scope.",
    "Defender detections reflect locally retained history. Third-party protection and cloud EDR require separate verification.",
)


def checks(policy):
    posture_checks = posture.scanners(policy)
    return {
        "posture": [DefenderScanner(), *posture_checks, network.rdp_scanner(policy)],
        "processes": processes.scanners(),
        "persistence": persistence.scanners(),
        "network": network.scanners(policy),
        "vulnerability": [*software.scanners(), *[
            check for check in posture_checks if check.scanner_id == "windows.posture.os"
        ]],
        "edr": edr.scanners(),
    }


def scan(device_id, policy, modules, catalog, *, collection_scope=None):
    engine = AssessmentEngine()
    registered = set()
    available = checks(policy)
    for module in modules:
        for scanner in available[module]:
            if scanner.scanner_id not in registered:
                engine.register("windows", scanner)
                registered.add(scanner.scanner_id)
    limitations = list(LIMITATIONS)
    if "vulnerability" in modules and not catalog:
        limitations.append("No reviewed advisory entries were supplied. Vulnerability applicability is unknown.")
    result = engine.run("windows", limitations=limitations,
                        device=Device(device_id), policy_version=policy.version)
    for index, item in enumerate(result.findings):
        if item.check_id == DefenderScanner.scanner_id:
            reference = EvidenceReference(item.check_id, "WinDefend")
            result.findings[index] = replace(item, reference=reference, confidence="high")
            result.observations.append(InventoryRecord(reference, item.observation))
    report = asdict(result)
    report.update(schema_version=2, toolkit_version=__version__, modules=list(modules))
    if collection_scope is not None:
        report["collection_scope"] = collection_scope
    policy_data = json.dumps(asdict(policy), sort_keys=True, separators=(",", ":"))
    report["policy_digest"] = hashlib.sha256(policy_data.encode()).hexdigest()
    software_records = [
        record for record in result.observations
        if record.reference.scanner_id in ("windows.software.uninstall", "windows.posture.os")
    ]
    candidates = match(software_records, catalog or []) if "vulnerability" in modules else []
    report["vulnerabilities"] = [asdict(item) for item in candidates]
    if "vulnerability" in modules:
        source_ids = {"windows.software.uninstall", "windows.posture.os"}
        source_coverage = {
            entry.scanner_id: entry.status for entry in result.coverage if entry.scanner_id in source_ids
        }
        inventory_complete = all(source_coverage.get(source) == "complete" for source in source_ids)
        unevaluable = [item for item in candidates if item.evaluation_gaps]
        status = "unknown" if not catalog or not software_records else (
            "evaluated" if inventory_complete and not unevaluable else "partial"
        )
        limitation = (
            "Matching is limited to supplied advisories and observed inventory. "
            "Catalog completeness and currency are unverified."
        )
        if not catalog:
            limitation += " No reviewed advisory entries were supplied."
        if not inventory_complete:
            limitation += " Software or Windows inventory coverage is incomplete."
        if not candidates:
            limitation += " Zero advisory candidates cannot establish absence of vulnerabilities."
        report["advisory_assessment"] = {
            "catalog_entries": len(catalog or []),
            "inventory_records": len(software_records),
            "status": status,
            "inventory_coverage": source_coverage,
            "applicability_counts": dict(Counter(item.applicability for item in candidates)),
            "unevaluable_candidates": len(unevaluable),
            "evaluation_gap_counts": dict(Counter(gap for item in unevaluable for gap in item.evaluation_gaps)),
            "limitation": limitation,
            "catalog_reviews": [
                {"advisory_id": item.advisory_id, "reviewed_on": item.reviewed_on,
                 "references": item.references, "provenance": item.provenance,
                 "limitations": item.limitations, "version_verified": item.version_verified}
                for item in sorted(catalog or [], key=lambda item: item.advisory_id)
            ],
        }
    if "edr" in modules:
        report["edr_connector"] = {
            "connector_id": edr.DefenderConnector.connector_id,
            "sources": [asdict(entry) for entry in result.coverage
                        if entry.scanner_id.startswith("windows.edr.defender.")],
        }
    alert_records = [row for row in result.observations
                     if row.reference.scanner_id == "windows.edr.defender.alerts"]
    report["edr_alerts"] = [asdict(item) for item in defender_snapshot(ScannerOutput([], alert_records))]
    return report
