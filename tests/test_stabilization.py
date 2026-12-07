from contextlib import redirect_stdout
from copy import deepcopy
from dataclasses import replace
from io import StringIO
import json
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from security_toolkit import storage
from security_toolkit.advisories import Advisory
from security_toolkit.assessment import scan
from security_toolkit.cli import main
from security_toolkit.config import Branding, Policy
from security_toolkit.core.engine import AssessmentEngine
from security_toolkit.core.models import CollectionStatus, CollectionUnavailable, Observation
from security_toolkit.reporting import publication
from security_toolkit.scanners.windows import edr, network, persistence, posture, powershell, processes
from security_toolkit.scanners.windows.inventory import InventoryScanner
from security_toolkit.scanners.windows.local_paths import LOCAL_PATHS
from security_toolkit.storage import compare_runs, database, finding_key, get_run, track

COLLECT = "security_toolkit.scanners.windows.powershell.collect"


def coverage(report, scanner_id):
    return next(item for item in report["coverage"] if item["scanner_id"] == scanner_id)


def firewall_rows(enabled):
    return [
        {"Name": name, "Enabled": str(enabled if name == "Public" else True)}
        for name in ("Public", "Private", "Domain")
    ]


def network_rows(query, enabled=False, **_):
    if query == posture.FIREWALL:
        return firewall_rows(enabled)
    if query == posture.RDP:
        return [{"Setting": "RDP", "Enabled": 0}]
    if query == network.SERVICES:
        return [{"Service": service, "State": "Absent"} for service in ("WinRM", "sshd")]
    return []


class EvidenceAndCoverageTests(unittest.TestCase):
    def test_framed_collection_outcomes(self):
        scanner = posture.scanners(Policy())[1]
        row = b'{"Row":{"Name":"Public","Enabled":"True"}}\n'
        cases = (
            (row + b'{"Status":"unavailable"}\n', 0, "partial", "access", 1),
            (b'{"Status":"complete"}\n', 0, "partial", "Missing expected", 0),
            (b'{"Status":"unavailable"}\n', 0, "unavailable", "access", 0),
            (b'{"Status":"unsupported"}\n', 0, "unsupported", "unsupported", 0),
            (row + b'private diagnostic\n', 0, "partial", "malformed", 1),
            (b'private diagnostic\n', 0, "error", "malformed", 0),
            (row + b'{"Row":', 7, "partial", "terminated", 1),
            (row, 0, "partial", "completion", 1),
        )
        for stdout, code, status, diagnostic, count in cases:
            with self.subTest(status=status, diagnostic=diagnostic):
                engine = AssessmentEngine()
                engine.register("windows", scanner)
                with patch.object(powershell, "_capture", return_value=(stdout, code, None)), \
                        patch.object(powershell, "_system_directory", return_value=Path.cwd()):
                    report = engine.run("windows")
                self.assertEqual(report.coverage[0].status, status)
                self.assertIn(diagnostic, report.coverage[0].limitation)
                self.assertNotIn("private diagnostic", repr(report))
                self.assertEqual(len(report.observations), count)
                self.assertTrue(all(item.status != "pass" for item in report.findings))
                if diagnostic != "Missing expected":
                    self.assertEqual(len(report.scanner_failures), 1)
        engine = AssessmentEngine()
        engine.register("windows", network.scanners(Policy())[3])
        with patch.object(powershell, "_capture", return_value=(b'{"Status":"complete"}\n', 0, None)), \
                patch.object(powershell, "_system_directory", return_value=Path.cwd()):
            report = engine.run("windows")
        self.assertEqual(report.coverage[0].status, "complete")
        self.assertEqual(report.observations, [])

    def test_capture_limits_and_timeout_reap_owned_process(self):
        row = b'{"Row":{"Fixture":1}}\n'
        for script, timeout, expected in (
            ("import time; time.sleep(10)", 0.25, "timeout"),
            ("import os; os.write(1, b'x' * 100000)", 5, "stdout_limit"),
            ("import os; os.write(2, b'x' * 100000)", 5, "stderr_limit"),
        ):
            processes = []

            real_popen = subprocess.Popen

            def start_process(*args, **kwargs):
                child = real_popen(*args, **kwargs)
                processes.append(child)
                return child

            with self.subTest(expected=expected), patch.object(powershell, "STDOUT_LIMIT", 128), \
                    patch.object(powershell, "STDERR_LIMIT", 128), \
                    patch.object(powershell.subprocess, "Popen", side_effect=start_process) as start:
                command = f"import os; os.write(1, {row!r}); {script}"
                stdout, code, reason = powershell._capture(
                    [sys.executable, "-c", command], Path.cwd(), timeout,
                )
                self.assertEqual(reason, expected)
                self.assertIsInstance(code, int)
                self.assertLessEqual(len(stdout), 128)
                self.assertTrue(stdout.startswith(row))
                self.assertEqual(processes[0].returncode, code)
                with self.assertRaises(powershell.CollectionInterrupted) as caught:
                    powershell._parse_frames(stdout, code, reason)
                self.assertEqual(caught.exception.rows, [{"Fixture": 1}])
                self.assertEqual(caught.exception.reason, expected)
                start.assert_called_once()

    def test_legacy_service_check_does_not_use_powershell(self):
        with patch("security_toolkit.cli.sys.platform", "win32"), patch(COLLECT) as collect, \
                patch("security_toolkit.scanners.windows.defender._query_service_state", return_value=4), \
                redirect_stdout(StringIO()) as out:
            self.assertEqual(main([]), 0)
        collect.assert_not_called()
        report = json.loads(out.getvalue())
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["findings"][0]["status"], "pass")

    def test_missing_control_fields_and_invalid_signature_age_are_partial(self):
        health, _ = edr.scanners()
        winrm = network.scanners(Policy())[2]
        defender = posture.scanners(Policy())[0]
        cases = (
            (health, {"Component": "Defender", "Mode": "Normal"}, "RealTimeProtectionEnabled"),
            (winrm, {"Location": "fixture"}, "AllowUnencryptedTraffic"),
            (defender, {"Component": "Defender", "Mode": "Normal", "AntivirusEnabled": True,
                        "RealTimeProtectionEnabled": True, "SignatureAge": 65535,
                        "SignatureVersion": "1.2", "SignatureUpdated": "2026-01-01T00:00:00Z"},
             "SignatureAge"),
        )
        for scanner, row, field in cases:
            with self.subTest(field=field), patch(COLLECT, return_value=[row]):
                output = scanner.scan()
                self.assertEqual(output.status, "partial")
                self.assertIn(field, output.observations[0].observation.evidence["UnavailableFields"])
                self.assertTrue(all(item.status != "pass" for item in output.findings))

    def test_missing_profile_and_invalid_fields_are_partial(self):
        rows = [{"Name": "Public", "Enabled": None, "Extra": "discarded"}]
        with patch(COLLECT, return_value=rows):
            output = next(item for item in posture.scanners(Policy())
                          if item.scanner_id.endswith(".firewall")).scan()
        self.assertIn("Domain", output.limitation)
        self.assertEqual(output.findings[0].status, "unknown")
        self.assertEqual(output.findings[0].observation.observed_state, "partial")
        self.assertEqual(output.observations[0].observation.evidence["UnavailableFields"], "Enabled")
        self.assertNotIn("Extra", output.observations[0].observation.evidence)

    def test_query_failures_and_not_applicable_are_distinct(self):
        engine = AssessmentEngine()
        for scanner in network.scanners(Policy())[:4]:
            engine.register("windows", scanner)
        with patch(COLLECT, side_effect=[
            CollectionUnavailable(CollectionStatus.UNSUPPORTED), PermissionError("private"),
            [], RuntimeError("private"),
        ]):
            report = engine.run("windows")
        self.assertEqual([item.status for item in report.coverage],
                         ["unsupported", "unavailable", "not_applicable", "error"])
        self.assertNotIn("private", repr(report))

    def test_observation_rejects_naive_time_and_nested_data(self):
        with self.assertRaises(ValueError):
            Observation("source", "2026-01-01T00:00:00", "observed", {"valid": True})
        with self.assertRaises(ValueError):
            Observation("source", "2026-01-01T00:00:00Z", "observed", {"nested": []})

    def test_advisory_rollup_reports_partial_inventory_and_provenance(self):
        from security_toolkit.scanners.windows.software import UNINSTALL

        entry = Advisory("vendor-record", "App", "Vendor", ("https://example.org/record",),
                         "2026-01-01", "Apply supported update", max_exclusive="2.0",
                         version_verified=True, provenance="Operator-reviewed vendor notice",
                         limitations="Edition remains unverified.")
        row = {"Scope": "LocalMachine", "View": "Registry64", "Key": "app",
               "Name": "App", "Publisher": "Vendor", "Version": "1.1"}
        with patch(COLLECT, side_effect=lambda query, **_: [row] if query == UNINSTALL else []):
            report = scan("fixture", Policy(), ["vulnerability"], [entry])
            no_catalog = scan("fixture", Policy(), ["vulnerability"], None)
        self.assertEqual(report["advisory_assessment"]["status"], "partial")
        self.assertEqual(report["vulnerabilities"][0]["applicability"], "potentially_applicable")
        self.assertEqual(report["advisory_assessment"]["catalog_reviews"][0]["provenance"], entry.provenance)
        self.assertEqual(no_catalog["advisory_assessment"]["status"], "unknown")


class LocalFilesystemPrivacyTests(unittest.TestCase):
    def test_script_guards_reject_unsafe_paths_before_filesystem_queries(self):
        drive_pattern, invalid_character_pattern, ambiguous_end, reserved_name = re.findall(
            r"-notmatch '([^']+)'|-match '([^']+)'", LOCAL_PATHS
        )
        drive_pattern = drive_pattern[0]
        invalid_character_pattern, ambiguous_end, reserved_name = (
            item[1] for item in (invalid_character_pattern, ambiguous_end, reserved_name)
        )

        def accepted(path):
            return (re.match(drive_pattern, path) and not re.search(invalid_character_pattern, path[3:])
                    and all(part and not re.search(ambiguous_end, part)
                            and not re.search(reserved_name, part, re.IGNORECASE)
                            for part in path[3:].split("\\")))

        for path in (r"\\private-host\share\app.exe", r"\\?\C:\app.exe", r"C:app.exe",
                     r"C:\..\app.exe", r"C:\path\app.exe:stream", r"C:\NUL.exe",
                     r"C:\folder.\app.exe", r"C:\folder\\app.exe", "C:/app.exe"):
            with self.subTest(path=path):
                self.assertFalse(accepted(path))
        self.assertTrue(accepted(r"C:\Program Files\Fixture\app.exe"))
        self.assertLess(LOCAL_PATHS.index("return 'unsafe_path'"), LOCAL_PATHS.index("DriveInfo"))
        self.assertLess(LOCAL_PATHS.index("return 'nonlocal_drive'"), LOCAL_PATHS.index("GetAttributes"))
        self.assertLess(LOCAL_PATHS.index("return 'unverified_drive'"), LOCAL_PATHS.index("GetAttributes"))
        self.assertLess(LOCAL_PATHS.index("return 'reparse_point'"), LOCAL_PATHS.index("for ($index"))
        self.assertIn("if ($errorKind -eq 'verified')", processes.QUERY)
        self.assertNotIn(".Subject", processes.QUERY)
        self.assertIn("$path -ne $expected", persistence.FOLDERS)
        self.assertLess(persistence.FOLDERS.index("if ($state -ne 'verified')"),
                        persistence.FOLDERS.index("EnumerateFileSystemInfos"))
        self.assertNotIn("Test-Path", persistence.FOLDERS)

    def test_process_retains_local_metadata_and_marks_skipped_certificates_partial(self):
        scanner, = processes.scanners()
        rows = [
            {"PID": 1, "ParentPID": 0, "Name": "fixture.exe", "Path": r"C:\Users\private-user\fixture.exe",
             "Signature": "embedded_certificate_present", "Publisher": "private subject",
             "Created": "2026-01-01T00:00:00Z"},
            *[
                {"PID": pid, "ParentPID": 0, "Name": "fixture.exe", "Signature": "not_inspected",
                 "CollectionError": reason}
                for pid, reason in enumerate(("unsafe_path", "nonlocal_drive", "reparse_point",
                                              "unverified_drive", "private provider exception"), 2)
            ],
        ]
        with patch(COLLECT, return_value=rows):
            output = scanner.scan()
        evidence = {record.observation.evidence["PID"]: record.observation
                    for record in output.observations}
        self.assertEqual(output.status, "partial")
        self.assertEqual(evidence[1].observed_state, "observed")
        self.assertEqual(evidence[1].evidence["Path"], r"C:\Users\[profile]\fixture.exe")
        for pid in range(2, 7):
            self.assertIsNone(evidence[pid].evidence["Path"])
            self.assertEqual(evidence[pid].observed_state, "partial")
            self.assertIn(evidence[pid].evidence["CollectionError"], output.limitation)
        self.assertEqual(evidence[6].evidence["CollectionError"], "collection_unavailable")
        self.assertNotIn("private", repr(output))

    def test_startup_retains_local_metadata_and_reports_blocked_paths(self):
        scanner = persistence.scanners()[1]
        local = {"Scope": "CommonStartup", "Name": "fixture.lnk", "Extension": ".lnk"}
        with patch(COLLECT, return_value=[local]):
            self.assertEqual(scanner.scan().status, "complete")
        for reason in ("redirected_startup_path", "reparse_point", "startup_reparse_entry"):
            with self.subTest(reason=reason), patch(COLLECT, return_value=[
                local, {"Scope": "Startup", "Name": "[unavailable]", "CollectionError": reason},
            ]):
                output = scanner.scan()
                self.assertEqual(output.status, "partial")
                self.assertEqual(len(output.observations), 2)
                self.assertIn(reason, output.limitation)

    def test_client_report_suppression_applies_to_markdown_and_pdf_sections(self):
        with patch(COLLECT, side_effect=network_rows):
            report = scan("fixture", Policy(), ["network"], None)
        issue = next(item for item in report["findings"] if item["status"] == "fail")
        issue["observation"]["evidence"]["Fixture"] = "private-finding-detail"
        report["edr_alerts"] = [{"detection_id": "private-alert-id", "timestamp": "private-alert-time"}]
        report["history"] = {"changes": [{
            "scanner_id": "fixture", "record_id": "private-history-id", "change": "changed",
            "before": {"evidence": {"Fixture": "private-history-detail"}}, "after": None,
        }]}
        report["observations"].append({
            "reference": {"scanner_id": "fixture"},
            "observation": {"observed_state": "partial",
                            "evidence": {"CollectionError": "private-provider-detail",
                                         "UnavailableFields": "private-field-detail"}},
        })
        branding = Branding(include_evidence=False)
        markdown = publication([report], "markdown", branding)
        self.assertNotIn(b"private", markdown)
        self.assertIn(b"changed", markdown)
        self.assertIn(b"Local detection records: 1", markdown)
        with patch("security_toolkit.reporting._pdf", return_value=b"pdf") as render:
            self.assertEqual(publication([report], "pdf", branding), b"pdf")
        self.assertNotIn("private", repr(render.call_args.args[0]))
        self.assertIn(b"private-finding-detail", publication([report], "json", branding))


class HistoryAndRenderingTests(unittest.TestCase):
    def test_resolution_requires_complete_evidence_on_both_sides(self):
        with patch(COLLECT, side_effect=network_rows):
            before = scan("fixture", Policy(), ["network"], None)
        with patch(COLLECT, side_effect=lambda query, **kw: network_rows(query, True, **kw)):
            after = scan("fixture", Policy(), ["network"], None)
        scanner_id = "windows.posture.firewall"
        self.assertEqual(compare_runs(before, after)["unresolved"], [])
        for side in ("baseline", "current"):
            for defect in ("partial", "unavailable", "unsupported", "missing evidence", "partial evidence"):
                with self.subTest(side=side, defect=defect):
                    old, new = deepcopy(before), deepcopy(after)
                    damaged = old if side == "baseline" else new
                    if defect == "missing evidence":
                        damaged["observations"] = []
                    elif defect == "partial evidence":
                        for row in damaged["observations"]:
                            row["observation"]["observed_state"] = "partial"
                    else:
                        coverage(damaged, scanner_id)["status"] = defect
                    issue, = compare_runs(old, new)["unresolved"]
                    self.assertEqual(issue["current_status"], "unverified")

    def test_account_scoped_history_requires_matching_context(self):
        scanner = "windows.persistence.registry"
        reference = {"scanner_id": scanner, "record_id": "entry"}
        observation = {"observed_state": "observed", "evidence": {"Name": "entry"}}
        before = {
            "schema_version": 2, "device": {"identifier": "fixture"}, "scan_id": "first",
            "started_at": "2026-01-01T00:00:00Z", "policy_version": "v1", "policy_digest": "digest",
            "coverage": [{"scanner_id": scanner, "version": "2", "status": "complete"}],
            "observations": [{"reference": reference, "observation": observation}],
            "findings": [{"check_id": "fixture.check", "reference": reference,
                          "observation": observation, "status": "needs_review"}],
        }
        after = deepcopy(before)
        after.update(scan_id="second", started_at="2026-01-02T00:00:00Z", collection_scope="scope-a")
        after["findings"][0]["status"] = "pass"
        issue, = compare_runs(before, after)["unresolved"]
        self.assertEqual(issue["current_status"], "unverified")
        self.assertEqual(compare_runs(dict(before, collection_scope="scope-a"), after)["unresolved"], [])
        before["collection_scope"] = "scope-b"
        after["observations"] = []
        comparison = compare_runs(before, after)
        self.assertEqual(comparison["changes"][0]["change"], "unverified")
        self.assertEqual(comparison["unresolved"][0]["current_status"], "unverified")
        # A pass in the new context cannot become the baseline for clearing the old issue.
        after["history"] = comparison
        after["observations"] = deepcopy(before["observations"])
        later = deepcopy(after)
        later.update(scan_id="third", started_at="2026-01-03T00:00:00Z")
        self.assertEqual(compare_runs(after, later)["unresolved"][0]["current_status"], "unverified")

    def test_scan_stores_optional_scope_and_can_read_older_snapshot(self):
        with TemporaryDirectory() as directory, patch("security_toolkit.cli.sys.platform", "win32"):
            path = Path(directory) / "history.sqlite"
            args = ["scan", "--device-id", "fixture", "--modules", "network", "--db", str(path)]
            scan_ids = []
            for options in ([], ["--collection-scope", "session-a"]):
                with patch(COLLECT, side_effect=network_rows), redirect_stdout(StringIO()) as out:
                    self.assertEqual(main(args + options), 0)
                    scan_ids.append(out.getvalue().strip())
            with database(path, read_only=True) as connection:
                self.assertNotIn("collection_scope", get_run(connection, scan_ids[0]))
                self.assertEqual(get_run(connection, scan_ids[1])["collection_scope"], "session-a")

    def test_history_checks_direction_schema_scanner_version_and_policy(self):
        with patch(COLLECT, side_effect=network_rows):
            before = scan("fixture", Policy(), ["network"], None)
        with patch(COLLECT, side_effect=lambda query, **kw: network_rows(query, True, **kw)):
            after = scan("fixture", Policy(), ["network"], None)
        scanner_id = "windows.posture.firewall"
        key = next(finding_key(item) for item in before["findings"] if item["status"] == "fail")
        changed = compare_runs(before, after)
        self.assertEqual(changed["unresolved"], [])
        item, = changed["changes"]
        self.assertEqual(item["before"]["evidence"]["Enabled"], "False")
        self.assertEqual(item["after"]["evidence"]["Enabled"], "True")
        for candidate in (dict(after, schema_version=1), before):
            with self.assertRaises(ValueError):
                compare_runs(before, candidate)
        with self.assertRaises(ValueError):
            compare_runs(after, before)
        updated_policy = dict(after, policy_digest="changed")
        issue, = compare_runs(before, updated_policy)["unresolved"]
        self.assertEqual(issue["finding_key"], key)
        self.assertEqual(issue["current_status"], "unverified")
        incompatible = deepcopy(after)
        coverage(incompatible, scanner_id)["version"] = "different"
        result = compare_runs(before, incompatible)
        self.assertEqual(result["incompatible_scanners"], [scanner_id])
        self.assertEqual(result["unresolved"][0]["current_status"], "unverified")

    def test_remediation_follows_unresolved_finding_through_stored_scans(self):
        with TemporaryDirectory() as directory, patch("security_toolkit.cli.sys.platform", "win32"):
            path = Path(directory) / "history.sqlite"
            args = ["scan", "--device-id", "fixture", "--modules", "network", "--db", str(path)]

            def run():
                with redirect_stdout(StringIO()) as out:
                    main(args)
                return out.getvalue().strip()

            with patch(COLLECT, side_effect=network_rows):
                first = run()
            with database(path) as connection:
                key = next(finding_key(item) for item in get_run(connection, first)["findings"]
                           if item["status"] == "fail")
                track(connection, first, key, "in_progress")
            with patch(COLLECT, side_effect=PermissionError("private")):
                second = run()
                third = run()
            with database(path, read_only=True) as connection:
                for scan_id in (second, third):
                    report = get_run(connection, scan_id)
                    self.assertEqual(report["remediation_tracking"][0]["status"], "in_progress")
                    self.assertEqual(report["history"]["unresolved"][0]["current_status"], "unverified")

    def test_markdown_legacy_coverage_and_history_values(self):
        legacy = {"schema_version": 1, "findings": [],
                  "scanner_failures": [{"scanner_id": "fixture", "error_type": "OSError"}]}
        text = publication([legacy], "markdown", Branding()).decode()
        self.assertIn("recorded failures in those assessments: 1", text)
        self.assertIn("Recorded execution coverage: unavailable", text)
        with patch(COLLECT, side_effect=network_rows):
            before = scan("fixture", Policy(), ["network"], None)
        with patch(COLLECT, side_effect=lambda query, **kw: network_rows(query, True, **kw)):
            after = scan("fixture", Policy(), ["network"], None)
        after["history"] = compare_runs(before, after)
        rendered = publication([after], "markdown", Branding()).decode()
        self.assertIn('Before: {"DefaultInboundAction": null, "Enabled": "False"', rendered)
        self.assertIn('After: {"DefaultInboundAction": null, "Enabled": "True"', rendered)
        self.assertEqual(json.loads(publication([after], "json", Branding()))["history"], after["history"])

    def test_read_only_history_does_not_create_database(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "missing.sqlite"
            with self.assertRaises(ValueError), database(path, read_only=True):
                self.fail("Absent database opened")
            self.assertFalse(path.exists())


class InventoryIdentityTests(unittest.TestCase):
    def test_process_pid_alone_cannot_establish_identity(self):
        current = {"PID": 7, "ParentPID": 1, "Name": "fixture.exe",
                   "Path": r"C:\fixture.exe", "Created": "2026-01-01T00:00:00Z"}
        for missing in ("Created", "PID", "both", "bad timestamp"):
            with self.subTest(missing=missing):
                row = dict(current)
                if missing == "both":
                    del row["PID"], row["Created"]
                elif missing == "bad timestamp":
                    row["Created"] = "2026-01-01T00:00:00"
                else:
                    del row[missing]
                with patch(COLLECT, return_value=[row]):
                    report = scan("fixture", Policy(), ["processes"], None, collection_scope="scope")
                evidence = report["observations"][0]["observation"]["evidence"]
                self.assertEqual(evidence["IdentityStatus"], "incomplete")
                self.assertEqual(evidence["Name"], current["Name"])
                self.assertEqual(report["coverage"][0]["status"], "partial")
                self.assertEqual(report["findings"], [])
        with patch(COLLECT, return_value=[current]):
            after = scan("fixture", Policy(), ["processes"], None, collection_scope="scope")
        self.assertEqual(after["coverage"][0]["status"], "complete")
        self.assertTrue(all(item["change"] == "unverified"
                            or item["change"] == "first_observed_after_incomplete"
                            for item in compare_runs(report, after)["changes"]))

    def test_normalized_identities_flag_collisions_and_lost_information(self):
        scanner = InventoryScanner("fixture", "fixture", "fixture", ("Name", "Value"), ("Name",))
        cases = (
            (r"C:\Users\fixture-a\file", r"C:\Users\fixture-b\file"),
            ("a" * 2048 + "1", "a" * 2048 + "2"),
            ("duplicate", "duplicate"),
        )
        for left, right in cases:
            with self.subTest(kind=left[:20]), patch(COLLECT, return_value=[
                {"Name": left, "Value": "a"}, {"Name": right, "Value": "b"},
            ]):
                result = scanner.scan()
                self.assertEqual(result.status, "partial")
                self.assertEqual(len({row.reference.record_id for row in result.observations}), 2)
                self.assertTrue(all(row.observation.evidence["IdentityStatus"] == "ambiguous"
                                    for row in result.observations))
        with patch(COLLECT, return_value=[{"Name": cases[0][0], "Value": "a"}]):
            row, = scanner.scan().observations
        self.assertEqual(row.observation.evidence["IdentityStatus"], "ambiguous")

    def test_reordered_and_changed_duplicates_do_not_pair_legacy_records(self):
        duplicate_rows = [{"Name": name, "Enabled": enabled}
                          for name, enabled in (("Domain", "True"), ("Private", "True"),
                                                ("Public", "False"), ("Public", "True"))]

        def firewall_report(rows):
            with patch(COLLECT, side_effect=lambda query, **kw: rows if query == posture.FIREWALL
                       else network_rows(query, **kw)):
                return scan("fixture", Policy(), ["network"], None)

        before = firewall_report(duplicate_rows)
        reordered = firewall_report(list(reversed(duplicate_rows)))
        self.assertEqual(compare_runs(before, reordered)["changes"], [])
        after = firewall_report(firewall_rows(True))
        scanner = "windows.posture.firewall"
        # Emulate the older schema-v2 scanner, which assigned ordinals without ambiguity markers.
        for report in (before, after):
            coverage(report, scanner).update(version="2", status="complete")
            for row in report["observations"]:
                if row["reference"]["scanner_id"] == scanner:
                    row["observation"]["observed_state"] = "observed"
                    row["observation"]["evidence"].pop("IdentityStatus", None)
        changes = compare_runs(before, after)
        self.assertTrue(changes["changes"])
        self.assertTrue(all(item["change"] == "unverified" and item["before"] is None
                            and item["after"] is None for item in changes["changes"]))
        self.assertEqual(changes["unresolved"][0]["current_status"], "unverified")

    def test_task_action_limitations_preserve_supported_actions_and_empty_sources(self):
        scanner = persistence.scanners()[2]
        task = {"Path": "\\", "Name": "fixture", "State": "Ready", "Enabled": True,
                "Executables": r"C:\fixture.exe", "ActionCount": 2, "UnsupportedActionCount": 1,
                "UnsupportedActionTypes": "com_handler", "UnavailableActionCount": 0}
        for row, status, reason in (
            (task, "partial", "unsupported_task_action"),
            (dict(task, UnsupportedActionCount=0, UnavailableActionCount=1), "partial",
             "task_action_details_unavailable"),
            (dict(task, ActionCount=1, UnsupportedActionCount=0, UnsupportedActionTypes=""), "complete", None),
        ):
            with self.subTest(reason=reason), patch(COLLECT, return_value=[row]):
                output = scanner.scan()
                self.assertEqual(output.status, status)
                evidence = output.observations[0].observation.evidence
                self.assertEqual(evidence["CollectionError"], reason)
                self.assertEqual(evidence["Executables"], task["Executables"])
        with patch(COLLECT, return_value=[]):
            self.assertEqual(scanner.scan().status, "complete")
        for status in ("unsupported", "unavailable"):
            with self.subTest(status=status), patch(COLLECT, side_effect=powershell.CollectionInterrupted([], status)):
                self.assertEqual(scanner.scan().status, status)


class AdvisoryApplicabilityTests(unittest.TestCase):
    def test_unevaluable_candidates_are_retained_and_counted(self):
        from security_toolkit.scanners.windows.software import UNINSTALL

        advisory = Advisory("fixture", "App", "Vendor", ("https://example.org/",), "2026-01-01",
                            "Review the update", max_exclusive="2", architecture="x64", release="fixture",
                            version_verified=True, provenance="operator reviewed")
        base = {"Scope": "LocalMachine", "View": "Registry64", "Name": "App", "Publisher": "Vendor",
                "Version": "1"}
        rows = [dict(base, Key=key, **changes) for key, changes in (
            ("missing-publisher", {"Publisher": None}), ("missing-version", {"Version": None}),
            ("invalid-version", {"Version": "vendor build"}), ("missing-selectors", {}),
            ("other-publisher", {"Publisher": "Someone else"}),
        )]
        os_row = {"Caption": "Windows fixture", "Version": "1", "Build": "123",
                  "Revision": 0, "Architecture": "x64"}
        with patch(COLLECT, side_effect=lambda query, **_: rows if query == UNINSTALL else [os_row]):
            report = scan("fixture", Policy(), ["vulnerability"], [advisory])
            zero = scan("fixture", Policy(), ["vulnerability"], [replace(advisory, product="Another app")])
        summary = report["advisory_assessment"]
        self.assertEqual(summary["status"], "partial")
        self.assertEqual(summary["unevaluable_candidates"], 4)
        self.assertEqual(summary["applicability_counts"], {"unknown": 3, "potentially_applicable": 1})
        self.assertEqual(summary["evaluation_gap_counts"], {
            "publisher_unavailable": 1, "version_unavailable": 1, "version_unrecognized": 1,
            "architecture_unavailable": 4, "release_unavailable": 4,
        })
        self.assertTrue(summary["catalog_reviews"][0]["version_verified"])
        self.assertEqual(summary["catalog_reviews"][0]["provenance"], "operator reviewed")
        self.assertIn(b"Candidates with missing or unusable evidence: 4",
                      publication([report], "markdown", Branding()))
        self.assertIn("Zero advisory candidates", zero["advisory_assessment"]["limitation"])


class PublicationRenderingTests(unittest.TestCase):
    def report(self):
        with patch(COLLECT, side_effect=network_rows):
            report = scan("fixture", Policy(), ["network"], None)
        evidence = report["findings"][0]["observation"]["evidence"]
        evidence["Fixture"] = "LongStart " + "W" * 12000 + " Café € 漢 😀 EndMarker"
        return report

    def test_markdown_retains_long_unicode_evidence_and_collection_limitations(self):
        report = self.report()
        markdown = publication([report], "markdown", Branding()).decode()
        self.assertIn("LongStart " + "W" * 12000 + " Café € 漢 😀 EndMarker", markdown)
        self.assertIn("Incomplete collection leaves security status unknown", markdown)
        self.assertIn("state ", markdown)
        self.assertEqual(json.loads(publication([report], "json", Branding())), report)

    def test_pdf_wraps_long_unicode_evidence_and_numbers_all_pages(self):
        try:
            from reportlab import rl_config
        except ModuleNotFoundError:
            self.skipTest("optional PDF dependency unavailable")

        report = self.report()
        with patch.object(rl_config, "pageCompression", 0):
            pdf = publication([report], "pdf", Branding())
            suppressed = publication([report], "pdf", Branding(include_evidence=False))
        pages = len(re.findall(rb"/Type /Page\b", pdf))
        self.assertGreater(pages, 2)
        self.assertEqual(re.findall(rb"\(Page (\d+)\) Tj", pdf),
                         [str(page).encode() for page in range(1, pages + 1)])
        self.assertIn(b"LongStart", pdf)
        self.assertIn(b"EndMarker", pdf)
        self.assertIn(rb"Caf\351 \200", pdf)
        self.assertIn(b"[U+6F22]", pdf)
        self.assertIn(b"[U+1F600]", pdf)
        self.assertNotIn(b"LongStart", suppressed)
        self.assertNotIn(b"EndMarker", suppressed)
        self.assertIn(b"Incomplete collection", suppressed)


class CrossRecordCorrectnessTests(unittest.TestCase):
    def reports(self):
        with patch(COLLECT, side_effect=network_rows):
            before = scan("fixture", Policy(), ["network"], None)
        with patch(COLLECT, side_effect=lambda query, **kw: network_rows(query, True, **kw)):
            after = scan("fixture", Policy(), ["network"], None)
        return before, after

    def records(self, before, after):
        issue = next(item for item in before["findings"] if item["status"] == "fail")
        reference = issue["reference"]
        return (
            next(item for item in after["findings"] if item["reference"] == reference),
            next(row for row in after["observations"] if row["reference"] == reference),
        )

    def test_contradictory_reference_cannot_be_published_or_clear_prior_issue(self):
        from security_toolkit.core.results import ReportValidationError, decode_report

        before, after = self.reports()
        finding, row = self.records(before, after)
        self.assertEqual(finding["status"], "pass")
        row["observation"]["evidence"]["Enabled"] = "False"
        with self.assertRaisesRegex(ReportValidationError, "Contradictory"):
            decode_report(json.dumps(after))
        issue, = compare_runs(before, after)["unresolved"]
        self.assertEqual(issue["current_status"], "unverified")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite"
            with database(path) as connection:
                storage.save_run(connection, after)
            with database(path, read_only=True) as connection:
                with self.assertRaisesRegex(ReportValidationError, "Contradictory"):
                    get_run(connection, after["scan_id"])

    def test_missing_duplicate_and_ambiguous_finding_evidence(self):
        from security_toolkit.core.results import ReportValidationError, validate_report

        before, original = self.reports()
        for defect, diagnostic in (
            ("missing", "Missing referenced observation"),
            ("duplicate", "Duplicate record identifiers"),
            ("ambiguous", "Insufficient evidence"),
            ("missing scanner", "Missing scanner coverage"),
        ):
            with self.subTest(defect=defect):
                after = deepcopy(original)
                finding, row = self.records(before, after)
                scanner = row["reference"]["scanner_id"]
                if defect == "missing":
                    after["observations"].remove(row)
                elif defect == "duplicate":
                    after["observations"].append(deepcopy(row))
                elif defect == "ambiguous":
                    for observation in (row["observation"], finding["observation"]):
                        observation["evidence"]["IdentityStatus"] = "ambiguous"
                else:
                    after["coverage"].remove(coverage(after, scanner))
                with self.assertRaisesRegex(ReportValidationError, diagnostic):
                    validate_report(after)
                self.assertEqual(compare_runs(before, after)["unresolved"][0]["current_status"], "unverified")

    def test_conflicting_or_insufficient_coverage_cannot_confirm_changes(self):
        from security_toolkit.core.results import ReportValidationError, validate_report

        before, after = self.reports()
        finding, _ = self.records(before, after)
        scanner = finding["reference"]["scanner_id"]
        validate_report(after)
        good = compare_runs(before, after)
        self.assertEqual(good["unresolved"], [])
        self.assertEqual([item["change"] for item in good["changes"]], ["changed"])
        for status in ("error", "unavailable", "unsupported", "partial", "not_applicable",
                       "conflicting", "recorded failure"):
            for side in ("baseline", "current"):
                with self.subTest(status=status, side=side):
                    old, new = deepcopy(before), deepcopy(after)
                    snapshot = old if side == "baseline" else new
                    entry = coverage(snapshot, scanner)
                    if status == "conflicting":
                        snapshot["coverage"].append(dict(entry, status="error"))
                    elif status == "recorded failure":
                        snapshot["scanner_failures"].append({
                            "scanner_id": scanner, "occurred_at": snapshot["finished_at"],
                            "error_type": "OSError", "winerror": None,
                        })
                    else:
                        entry["status"] = status
                    with self.assertRaises(ReportValidationError):
                        validate_report(snapshot)
                    result = compare_runs(old, new)
                    self.assertEqual([item["change"] for item in result["changes"]], ["unverified"])
                    self.assertEqual(result["unresolved"][0]["current_status"], "unverified")

    def test_older_recorded_changes_with_insufficient_coverage_remain_readable(self):
        from security_toolkit.core.results import decode_report

        before, after = self.reports()
        finding, _ = self.records(before, after)
        scanner = finding["reference"]["scanner_id"]
        after["history"] = compare_runs(before, after)
        self.assertEqual(decode_report(json.dumps(after))["history"]["changes"][0]["change"], "changed")
        coverage(after, scanner)["status"] = "error"
        for item in after["findings"]:
            if item["reference"]["scanner_id"] == scanner:
                item["status"] = "unknown"
        original, = after["history"]["changes"]
        restored, = decode_report(json.dumps(after))["history"]["changes"]
        self.assertEqual(restored, dict(original, change="unverified"))
        self.assertEqual(original["change"], "changed")

    def test_supported_older_reports_do_not_need_references(self):
        from security_toolkit.core.results import decode_report

        before, _ = self.reports()
        issue = next(item for item in before["findings"] if item["status"] == "fail")
        issue = {key: issue[key] for key in ("check_id", "platform", "status", "kind", "summary", "observation")}
        legacy = {"schema_version": 1, "findings": [issue]}
        self.assertEqual(decode_report(json.dumps(legacy)), legacy)
        before["findings"] = [issue]
        for field in ("policy_digest", "collection_scope", "toolkit_version"):
            before.pop(field, None)
        self.assertEqual(decode_report(json.dumps(before))["findings"], [issue])

    def test_stored_workflow_overlays_preserve_each_source_without_rewriting(self):
        before, _ = self.reports()
        issue = next(item for item in before["findings"] if item["status"] == "fail")
        key = finding_key(issue)

        def tracking(finding, status):
            return {"finding_key": finding, "status": status, "updated_at": before["finished_at"]}

        before["history"] = {
            "before": "older", "after": before["scan_id"], "changes": [], "unresolved": [],
            "remediation_tracking": [tracking("nested-only", "open"), tracking("shared", "open"),
                                     tracking(key, "open")],
        }
        before["remediation_tracking"] = [
            tracking("top-only", "accepted"), tracking("shared", "in_progress"), tracking(key, "in_progress"),
        ]
        with TemporaryDirectory() as directory:
            path = Path(directory) / "fixture.sqlite"
            output = Path(directory) / "report.json"
            scan_id = before["scan_id"]
            with database(path) as connection:
                storage.save_run(connection, before)
                raw = connection.execute("SELECT payload FROM runs").fetchone()[0]
            with database(path, read_only=True) as connection:
                initial = get_run(connection, scan_id)["remediation_tracking"]
            self.assertEqual({entry["finding_key"]: entry["status"] for entry in initial},
                             {key: "in_progress", "nested-only": "open", "shared": "in_progress",
                              "top-only": "accepted"})
            with database(path) as connection:
                track(connection, scan_id, key, "addressed")
            expected = {key: "addressed", "nested-only": "open", "shared": "in_progress", "top-only": "accepted"}
            db_before = path.read_bytes()
            with redirect_stdout(StringIO()) as stdout:
                self.assertEqual(main(["history", "--db", str(path), scan_id]), 0)
            self.assertEqual(main(["report", "--db", str(path), "--scan-id", scan_id, "--output", str(output)]), 0)
            for snapshot in (json.loads(stdout.getvalue()), json.loads(output.read_bytes())):
                items = snapshot["remediation_tracking"]
                self.assertEqual(len(items), len(expected))
                self.assertEqual([item["finding_key"] for item in items], sorted(expected))
                self.assertEqual({item["finding_key"]: item["status"] for item in items}, expected)
                self.assertEqual(snapshot["history"]["remediation_tracking"],
                                 before["history"]["remediation_tracking"])
            self.assertEqual(path.read_bytes(), db_before)
            with database(path, read_only=True) as connection:
                self.assertEqual(connection.execute("SELECT payload FROM runs").fetchone()[0], raw)
