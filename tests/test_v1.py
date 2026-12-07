from contextlib import contextmanager, redirect_stderr, redirect_stdout
import base64
from dataclasses import asdict
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import re
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from security_toolkit.advisories import Advisory, load_catalog, match
from security_toolkit.assessment import MODULES, checks, scan
from security_toolkit.cli import main
from security_toolkit.config import Branding, Policy, load_configuration
from security_toolkit.core.models import EvidenceReference, InventoryRecord, Observation
from security_toolkit.reporting import publication
from security_toolkit.scanners.windows import edr, network, posture, powershell
from security_toolkit import storage
from security_toolkit.storage import compare_runs, database, finding_key, get_run, save_run, track


POWER = "security_toolkit.scanners.windows.powershell.collect"
SERVICE = "security_toolkit.scanners.windows.defender._query_service_state"


class CollectorTests(unittest.TestCase):
    def test_full_scan_isolates_source_error_and_serializes_inventory(self):
        queries = {
            scanner.query: [] for group in checks(Policy()).values() for scanner in group
            if hasattr(scanner, "query")
        }
        queries.update({
            posture.DEFENDER: [{"Component": "Defender", "Mode": "Passive Mode"}],
            posture.OS: [{"Caption": "Windows fixture", "Architecture": "64-bit", "Build": "123"}],
            posture.FIREWALL: [{"Name": "Public", "Enabled": "False"}],
            posture.RDP: [{"Setting": "RDP", "Enabled": 1}],
            network.TCP: [{"Address": "127.0.0.1", "Port": 22, "PID": 10, "State": "Listen",
                           "RemoteAddress": "must not be retained"}],
            edr.DETECTIONS: [{"DetectionID": "id1", "ThreatID": "1", "Severity": "4"}],
        })

        def collect(query, **kwargs):
            if query == network.UDP:
                raise PermissionError("private path")
            return queries[query]

        with patch(POWER, side_effect=collect), patch(SERVICE, return_value=4):
            report = scan("device-a", Policy(), MODULES, [])
        self.assertEqual(report["schema_version"], 2)
        self.assertEqual(report["edr_alerts"][0]["severity"], "4")
        self.assertEqual(len(report["coverage"]), len({x["scanner_id"] for x in report["coverage"]}))
        self.assertEqual(report["scanner_failures"][0]["error_type"], "PermissionError")
        self.assertNotIn("private path", json.dumps(report))
        self.assertNotIn("must not be retained", json.dumps(report))
        status = {item["check_id"]: item["status"] for item in report["findings"]}
        self.assertEqual(status["windows.posture.defender.protection_mode"], "needs_review")
        self.assertEqual(status["windows.posture.firewall.profile_enabled"], "fail")
        self.assertEqual(status["windows.network.rdp.rdp"], "needs_review")
        self.assertTrue(any("applicability is unknown" in line for line in report["limitations"]))

    def test_powershell_runner_uses_absolute_binary_and_fixed_arguments(self):
        def fake_directory(buffer, capacity):
            buffer.value = str(Path.cwd() / "windows-fixture")
            return len(buffer.value)

        with (
            patch.object(powershell.ctypes, "WinDLL", create=True) as library,
            patch.object(powershell, "_capture") as capture,
        ):
            library.return_value.GetWindowsDirectoryW.side_effect = fake_directory
            capture.return_value = (b'{"Row":{"A":1}}\n{"Status":"complete"}\n', 0, None)
            self.assertEqual(powershell.collect("Get-MpComputerStatus", timeout=5), [{"A": 1}])
            (arguments, directory, timeout), _ = capture.call_args
            self.assertTrue(Path(arguments[0]).is_absolute())
            self.assertIn("-NoProfile", arguments)
            self.assertIn("-NonInteractive", arguments)
            self.assertEqual(Path(arguments[0]).parents[2], directory)
            self.assertEqual(timeout, 5)
            script = base64.b64decode(arguments[-1]).decode("utf-16-le")
            self.assertIn("Get-MpComputerStatus", script)
            self.assertIn("ForEach-Object { Write-CollectionFrame @{Row=$_} }", script)

    def test_defender_connector_partial_availability(self):
        with patch(POWER, side_effect=[PermissionError("private"), [
            {"DetectionID": "a", "ThreatID": "b", "DetectedAt": "2025-01-01T00:00:00Z"},
        ]]):
            snapshot = edr.DefenderConnector().collect()
        self.assertTrue(snapshot.available)
        self.assertEqual(snapshot.alerts[0].detection_id, "a")
        self.assertIsNone(snapshot.alerts[0].severity)
        self.assertIn("PermissionError", snapshot.errors[0])
        self.assertNotIn("private", snapshot.errors[0])


class AdvisoryTests(unittest.TestCase):
    def test_requires_publisher_and_trustworthy_version_scope(self):
        def record(publisher, version):
            return InventoryRecord(
                EvidenceReference("software", "item"),
                Observation("fixture", "2025-01-01T00:00:00Z", "observed",
                            {"Name": " Fixture  App ", "Publisher": publisher, "Version": version}),
            )

        entry = Advisory("fixture", "fixture app", "fixture publisher", ("https://example.org/",),
                         "2025-01-01", "Apply the reviewed update.", "1.2", "2.0", version_verified=True)
        self.assertEqual(match([record("fixture publisher", "1.2.0")], [entry])[0].applicability, "applicable")
        self.assertEqual(match([record("fixture publisher", "version two")], [entry])[0].applicability, "unknown")
        self.assertEqual(match([record("fixture publisher", "2")], [entry]), [])
        self.assertEqual(match([record("other publisher", "1.2")], [entry]), [])

        with TemporaryDirectory() as directory:
            path = Path(directory) / "catalog.json"
            path.write_text(json.dumps({"schema_version": 1, "advisories": [asdict(entry)]}))
            self.assertEqual(load_catalog(path), [entry])
            path.write_text(json.dumps({"schema_version": 1, "advisories": [
                dict(asdict(entry), references=["file:///private"]),
            ]}))
            with self.assertRaises(ValueError):
                load_catalog(path)


class HistoryAndReportingTests(unittest.TestCase):
    def make_report(self, enabled):
        with patch(POWER, return_value=[
            {"Name": name, "Enabled": str(enabled if name == "Public" else True)}
            for name in ("Domain", "Private", "Public")
        ]):
            return scan("dev-a", Policy(), ["network"], None)

    def test_incomplete_history_never_implies_resolution(self):
        before = self.make_report(False)
        after = self.make_report(True)
        key = next(finding_key(f) for f in before["findings"] if f["status"] == "fail")
        self.assertNotIn(key, {item["finding_key"] for item in compare_runs(before, after)["unresolved"]})
        after["coverage"] = []
        after["observations"] = []
        after["findings"] = []
        history = compare_runs(before, after)
        self.assertIn(key, {item["finding_key"] for item in history["unresolved"]})
        self.assertTrue(all(change["change"] == "unverified" for change in history["changes"]))

    def test_sqlite_cli_and_aggregate_report(self):
        before = self.make_report(False)
        after = self.make_report(True)
        with TemporaryDirectory() as directory:
            root = Path(directory)
            db_path = root / "history.sqlite"
            config = root / "config.toml"
            config.write_text('[report]\nclient = "Fixture Client"\ninclude_evidence = false\n')
            branding = load_configuration(config).report
            scan_id = before["scan_id"]
            key = next(finding_key(f) for f in before["findings"] if f["status"] == "fail")
            with database(db_path) as connection:
                save_run(connection, before)
                save_run(connection, after)
                track(connection, scan_id, key, "in_progress")
            with database(db_path) as connection:
                self.assertEqual(get_run(connection, scan_id)["remediation_tracking"][0]["status"], "in_progress")
            output = root / "aggregate.md"
            self.assertEqual(main([
                "report", "--db", str(db_path), "--scan-id", scan_id, "--scan-id", after["scan_id"],
                "--config", str(config), "--format", "markdown", "--output", str(output),
            ]), 0)
            text = output.read_text(encoding="utf-8")
            self.assertIn("Fixture Client", text)
            self.assertIn("Assessments supplied: 2", text)
            self.assertNotIn("Evidence ", text)
            self.assertFalse(branding.include_evidence)
            if os.name == "posix":
                self.assertEqual(output.stat().st_mode & 0o777, 0o600)
                self.assertEqual(db_path.stat().st_mode & 0o777, 0o600)

    def test_scan_command_with_mocked_windows_collector(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "scan.json"
            with (
                patch("security_toolkit.cli.sys.platform", "win32"),
                patch(POWER, return_value=[{"PID": 7, "ParentPID": 1, "Name": "fixture.exe", "Path": "fixture.exe",
                                            "Created": "2026-01-01T00:00:00Z"}]),
                redirect_stdout(StringIO()) as output,
            ):
                self.assertEqual(main([
                    "scan", "--device-id", "lab-a", "--modules", "processes", "--output", str(path),
                ]), 0)
            report = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(report["observations"][0]["observation"]["evidence"]["PID"], 7)
            self.assertEqual(output.getvalue().strip(), report["scan_id"])

    def test_new_scan_rejects_fedora(self):
        with patch("security_toolkit.cli.sys.platform", "linux"), redirect_stderr(StringIO()):
            with self.assertRaises(SystemExit) as error:
                main(["scan", "--device-id", "lab-a"])
        self.assertEqual(error.exception.code, 2)

    @unittest.skipUnless(importlib.util.find_spec("reportlab"), "optional PDF dependency unavailable")
    def test_pdf_single_and_aggregate(self):
        report = self.make_report(False)
        branding = Branding(client="<Fixture & Client>", title="Fixture assessment")
        for reports in ([report], [report, self.make_report(True)]):
            payload = publication(reports, "pdf", branding)
            self.assertTrue(payload.startswith(b"%PDF-"))
            self.assertIn(b"%%EOF", payload)


class OutputIntegrityTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(TemporaryDirectory())
        self.root = Path(directory)
        self.db = self.root / "history.sqlite"
        self.output = self.root / "assessment.json"
        self.scan_args = ["scan", "--device-id", "fixture", "--modules", "processes",
                          "--db", str(self.db), "--output", str(self.output)]
        self.enterContext(patch("security_toolkit.cli.sys.platform", "win32"))
        self.enterContext(patch(POWER, return_value=[
            {"PID": 7, "ParentPID": 1, "Name": "fixture.exe", "Path": "fixture.exe",
             "Created": "2026-01-01T00:00:00Z"},
        ]))

    def failed_command(self, args):
        with redirect_stderr(StringIO()) as err, redirect_stdout(StringIO()) as out, \
                self.assertRaises(SystemExit) as error:
            main(args)
        self.assertEqual(error.exception.code, 2)
        self.assertEqual(out.getvalue(), "")
        self.assertNotIn("private fixture", err.getvalue())
        return err.getvalue()

    def test_write_and_close_failures_remove_only_owned_temporary_files(self):
        existing = self.root / "existing.txt"
        existing.write_bytes(b"keep")
        original = os.fdopen
        for phase in ("write", "close", "sync"):
            with self.subTest(phase=phase):
                @contextmanager
                def fail(fd, mode, **kwargs):
                    with original(fd, mode, **kwargs) as handle:
                        if phase == "write":
                            handle.write(b"prefix")
                            raise OSError("private fixture")
                        yield handle
                    if phase == "close":
                        raise OSError("private fixture")

                sync = OSError("private fixture") if phase == "sync" else None
                with patch.object(storage.os, "fdopen", side_effect=fail), \
                        patch.object(storage.os, "fsync", side_effect=sync), self.assertRaises(OSError):
                    storage.write_private(self.output, b"complete")
                self.assertEqual(list(self.root.iterdir()), [existing])
                self.assertEqual(existing.read_bytes(), b"keep")

    def test_publication_collision_and_link_failure_preserve_files(self):
        self.output.write_bytes(b"existing")
        self.failed_command(self.scan_args)
        self.assertFalse(self.db.exists())
        with self.assertRaises(FileExistsError):
            storage.write_private(self.output, b"replacement")
        self.assertEqual(self.output.read_bytes(), b"existing")
        other = self.root / "other.json"
        with patch.object(storage.os, "link", side_effect=PermissionError("private fixture")), \
                self.assertRaises(PermissionError):
            storage.write_private(other, b"complete")
        self.assertEqual(list(self.root.iterdir()), [self.output])

    def test_transaction_error_rolls_back_changes(self):
        with database(self.db) as connection:
            connection.execute("INSERT INTO catalog VALUES (1, '[]')")
        with self.assertRaises(sqlite3.IntegrityError), database(self.db) as connection:
            connection.execute("UPDATE catalog SET payload = '[1]'")
            connection.execute("INSERT INTO catalog VALUES (1, '[]')")
        with database(self.db, read_only=True) as connection:
            self.assertEqual(connection.execute("SELECT payload FROM catalog").fetchone()[0], "[]")

    def test_commit_failure_does_not_publish_and_scan_can_retry(self):
        class CommitFailure(sqlite3.Connection):
            def commit(self):
                raise sqlite3.OperationalError("private fixture")

        connect = sqlite3.connect

        def fail_commit(*args, **kwargs):
            return connect(*args, factory=CommitFailure, **kwargs)

        with patch.object(storage.sqlite3, "connect", side_effect=fail_commit):
            self.failed_command(self.scan_args)
        self.assertFalse(self.output.exists())
        with database(self.db) as connection:
            self.assertEqual(storage.list_runs(connection), [])
        with patch.object(storage.sqlite3, "connect", side_effect=fail_commit):
            self.failed_command(self.scan_args)
        self.assertFalse(self.output.exists())
        with database(self.db, read_only=True) as connection:
            self.assertEqual(storage.list_runs(connection), [])
        with redirect_stdout(StringIO()):
            self.assertEqual(main(self.scan_args), 0)

    def test_saved_assessment_can_recover_after_publication_failure(self):
        with patch.object(storage.os, "link", side_effect=PermissionError("private fixture")):
            diagnostic = self.failed_command(self.scan_args)
        self.assertFalse(self.output.exists())
        self.assertEqual(list(self.root.iterdir()), [self.db])
        scan_id = re.search(r"assessment ([0-9a-f-]{36}) saved", diagnostic)[1]
        with database(self.db, read_only=True) as connection:
            self.assertEqual(get_run(connection, scan_id)["scan_id"], scan_id)
        self.assertEqual(main(["report", "--db", str(self.db), "--scan-id", scan_id,
                               "--output", str(self.output)]), 0)
        self.assertEqual(json.loads(self.output.read_bytes())["scan_id"], scan_id)

    def test_destination_created_during_scan_is_preserved(self):
        link = os.link

        def occupy_destination(temporary, destination):
            destination.write_bytes(b"concurrent output")
            link(temporary, destination)

        with patch.object(storage.os, "link", side_effect=occupy_destination):
            diagnostic = self.failed_command(self.scan_args)
        self.assertIn("saved, but report output did not complete", diagnostic)
        self.assertEqual(self.output.read_bytes(), b"concurrent output")
        self.assertEqual(set(self.root.iterdir()), {self.output, self.db})

    def test_invalid_commands_do_not_prepare_writable_artifacts(self):
        malformed = self.root / "invalid.json"
        malformed.write_text("{", encoding="utf-8")
        commands = (
            ["remediate-track", "--db", str(self.db), "missing", "key", "open"],
            ["advisory-import", "--db", str(self.db), str(malformed)],
            self.scan_args + ["--baseline", "missing"],
            self.scan_args + ["--output", str(self.db)],
            self.scan_args + ["--output", str(self.root / "missing" / "report.json")],
            ["report", "--input", str(malformed), "--output", str(self.output)],
        )
        for args in commands:
            with self.subTest(command=args[0]):
                self.failed_command(args)
                self.assertEqual(list(self.root.iterdir()), [malformed])

    @unittest.skipUnless(os.name == "posix", "requires POSIX mode bits")
    def test_existing_database_permissions_are_preserved(self):
        with database(self.db):
            pass
        self.db.chmod(0o640)
        with redirect_stdout(StringIO()):
            self.assertEqual(main(self.scan_args), 0)
        self.assertEqual(self.db.stat().st_mode & 0o777, 0o640)

    def test_invalid_advisory_import_preserves_previous_catalog(self):
        source = self.root / "catalog.json"
        entry = Advisory("fixture", "App", "Vendor", ("https://example.org/",),
                         "2026-01-01", "Review update")
        source.write_text(json.dumps({"schema_version": 1, "advisories": [asdict(entry)]}),
                          encoding="utf-8")
        args = ["advisory-import", "--db", str(self.db), str(source)]
        self.assertEqual(main(args), 0)
        before = self.db.read_bytes()
        source.write_text('{"advisories": [null]}', encoding="utf-8")
        self.failed_command(args)
        self.assertEqual(self.db.read_bytes(), before)
        with database(self.db, read_only=True) as connection:
            self.assertEqual(storage.get_catalog(connection)[0].advisory_id, "fixture")

    def test_normal_json_and_markdown_publication(self):
        source = self.root / "legacy.json"
        source.write_text('{"schema_version": 1, "findings": []}', encoding="utf-8")
        for format_name, prefix in (("json", b"{"), ("markdown", b"#")):
            with self.subTest(format_name=format_name):
                output = self.root / f"out.{format_name}"
                self.assertEqual(main(["report", "--input", str(source), "--output", str(output),
                                       "--format", format_name]), 0)
                self.assertTrue(output.read_bytes().startswith(prefix))

    @unittest.skipUnless(importlib.util.find_spec("reportlab"), "optional PDF dependency unavailable")
    def test_normal_pdf_publication(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(main(self.scan_args + ["--output", str(self.output.with_suffix(".pdf")),
                                                   "--format", "pdf"]), 0)
        self.assertTrue(self.output.with_suffix(".pdf").read_bytes().startswith(b"%PDF-"))

    def report_input(self, report):
        source = self.root / "import.json"
        source.write_text(json.dumps(report), encoding="utf-8")
        return ["report", "--input", str(source), "--output", str(self.output)]

    def test_import_rejects_bad_nested_records_in_every_format(self):
        report = scan("fixture", Policy(), ["processes"], None)
        observation = report["observations"][0]["observation"]
        finding = {
            "check_id": "test.check", "platform": "windows", "status": "pass",
            "kind": "control_check", "summary": "Fixture summary", "observation": observation,
        }
        malformed = (
            ("findings[0].status", dict(report, findings=[dict(finding, status="private fixture")])),
            ("findings[0].observation", dict(report, findings=[dict(finding, observation=[])])),
            ("observations[0].reference", dict(report, observations=[dict(observation=observation, reference={})])),
            ("observations[0].observation.evidence", dict(report, observations=[
                dict(report["observations"][0], observation=dict(observation, evidence={"nested": [1]}))
            ])),
            ("coverage[0].status", dict(report, coverage=[dict(report["coverage"][0], status=False)])),
            ("assessment.coverage", dict(report, coverage=report["coverage"] * 2)),
            ("scanner_failures[0].occurred_at", dict(report, scanner_failures=[
                {"scanner_id": "fixture", "error_type": "OSError", "occurred_at": "2026-01-01"}
            ])),
            ("vulnerabilities[0].advisory", dict(report, vulnerabilities=[{"advisory": None}])),
            ("edr_alerts[0].reference", dict(report, edr_alerts=[{"detection_id": "fixture"}])),
        )
        for format_name in ("json", "markdown", "pdf"):
            for field, candidate in malformed:
                with self.subTest(format=format_name, field=field):
                    args = self.report_input(candidate) + ["--format", format_name]
                    self.assertIn(field, self.failed_command(args))
                    self.assertEqual({path.name for path in self.root.iterdir()}, {"import.json"})

    def test_import_rejects_unsupported_schema_and_missing_fields(self):
        for version in (0, 3, "2", True, 2.0, None):
            with self.subTest(version=version):
                args = self.report_input({"schema_version": version, "findings": []})
                self.assertIn("schema_version 1 or 2", self.failed_command(args))
        report = scan("fixture", Policy(), ["processes"], None)
        for missing in ("findings", "platform", "device", "observations", "limitations"):
            with self.subTest(missing=missing):
                candidate = dict(report)
                del candidate[missing]
                self.assertIn(f"Missing required field assessment.{missing}", self.failed_command(
                    self.report_input(candidate)
                ))
        self.assertFalse(self.output.exists())

    def test_import_rejects_duplicate_json_fields_and_non_finite_numbers(self):
        args = self.report_input({})
        for payload, diagnostic in (
            ('{"schema_version":1,"findings":[],"findings":null}', "Duplicate object fields"),
            ('{"schema_version":1,"findings":[],"other":NaN}', "Non-finite number"),
            ('{"schema_version":1,"findings":[],"other":1e500}', "Non-finite number"),
        ):
            with self.subTest(payload=payload):
                (self.root / "import.json").write_text(payload, encoding="utf-8")
                self.assertIn(diagnostic, self.failed_command(args))
                self.assertFalse(self.output.exists())

    def test_import_rejects_inconsistent_history(self):
        report = scan("fixture", Policy(), ["processes"], None)
        observation = report["observations"][0]["observation"]
        change = {
            **report["observations"][0]["reference"],
            "change": "newly_observed", "before": None, "after": observation,
        }
        history = {"before": "earlier", "after": report["scan_id"], "changes": [change], "unresolved": []}
        for field, invalid in (
            ("history", {"after": "different-scan"}),
            ("history.changes[0].change", {"changes": [dict(change, change="deleted")]}),
            ("history.changes[0]", {"changes": [dict(change, before=observation)]}),
            ("history.changes[0]", {"changes": [
                dict(change, after=dict(observation, observed_state="partial"))
            ]}),
            ("history.changes[0].after.evidence", {"changes": [
                dict(change, after=dict(observation, evidence=None))
            ]}),
            ("history.unresolved[0].previous_status", {"unresolved": [
                {"finding_key": "fixture", "previous_status": "pass", "current_status": "unverified"}
            ]}),
            ("history.remediation_tracking[0].status", {"remediation_tracking": [
                {"finding_key": "fixture", "status": True, "updated_at": report["finished_at"]}
            ]}),
        ):
            with self.subTest(field=field):
                args = self.report_input(dict(report, history=dict(history, **invalid)))
                self.assertIn(field, self.failed_command(args))
                self.assertFalse(self.output.exists())

    def test_missing_pdf_dependency_fails_before_database_or_output_creation(self):
        from builtins import __import__ as original_import

        def import_without_pdf(name, *args, **kwargs):
            if name.startswith("reportlab"):
                raise ModuleNotFoundError("private fixture", name="reportlab")
            return original_import(name, *args, **kwargs)

        with patch("builtins.__import__", side_effect=import_without_pdf):
            self.assertIn("Install requirements-pdf.txt", self.failed_command(self.scan_args + ["--format", "pdf"]))
        self.assertEqual(list(self.root.iterdir()), [])

    def test_renderer_errors_are_sanitized_in_scan_and_report(self):
        for error in (RuntimeError("private fixture"), ModuleNotFoundError("private fixture", name="internal")):
            with self.subTest(error=type(error)):
                with patch("security_toolkit.reporting._pdf", side_effect=error):
                    self.assertIn("Report rendering failed", self.failed_command(self.scan_args + ["--format", "pdf"]))
                    args = self.report_input({"schema_version": 1, "findings": []})
                    self.assertIn("Report rendering failed", self.failed_command(args + ["--format", "pdf"]))
                self.assertFalse(self.output.exists())
                self.assertFalse(self.db.exists())

    def test_bad_import_or_stored_payload_keeps_existing_output_and_database(self):
        with redirect_stdout(StringIO()):
            self.assertEqual(main(self.scan_args), 0)
        output_before = self.output.read_bytes()
        with database(self.db) as connection:
            scan_id = storage.list_runs(connection)[0]["scan_id"]
            connection.execute("UPDATE runs SET payload = ?", ('{"schema_version":2,"findings":[]}',))
        database_before = self.db.read_bytes()
        existing = json.loads(output_before)
        args = self.report_input(existing)
        self.assertIn("output file already exists", self.failed_command(args))
        database_args = ["report", "--db", str(self.db), "--scan-id", scan_id, "--output", str(self.output)]
        self.assertIn("Missing required field", self.failed_command(database_args))
        self.assertEqual(self.output.read_bytes(), output_before)
        self.assertEqual(self.db.read_bytes(), database_before)
        self.assertEqual({path.name for path in self.root.iterdir()}, {"import.json", self.db.name, self.output.name})

    def test_generated_legacy_and_v2_imports_preserve_json(self):
        from security_toolkit.core.engine import AssessmentEngine
        from security_toolkit.reporting import render_json
        from security_toolkit.scanners.windows.defender import DefenderScanner

        engine = AssessmentEngine()
        engine.register("windows", DefenderScanner())
        with patch("security_toolkit.scanners.windows.defender._query_service_state", return_value=4):
            legacy = json.loads(render_json(engine.run("windows")))
        full = json.loads(json.dumps(scan("fixture", Policy(), ["processes"], None)))
        full["extension"] = {"evidence": ["Ж", {"detail": "漢"}]}
        for candidate in (legacy, full):
            with self.subTest(schema=candidate["schema_version"]):
                self.assertEqual(main(self.report_input(candidate)), 0)
                self.assertEqual(json.loads(self.output.read_bytes()), candidate)
                self.output.unlink()

    def test_catalog_import_rejects_ambiguous_json_before_replacement(self):
        source = self.root / "catalog.json"
        args = ["advisory-import", "--db", str(self.db), str(source)]

        def entry(identifier):
            return Advisory(identifier, "App", "Vendor", ("https://example.org/",),
                            "2026-01-01", "Review update")

        original, replacement = entry("original"), entry("replacement")
        source.write_text(json.dumps({"schema_version": 1, "advisories": [asdict(original)]}), encoding="utf-8")
        self.assertEqual(main(args), 0)
        before = self.db.read_bytes()

        for payload, diagnostic in (
            ('{"schema_version":true,"advisories":[]}', "schema_version 1"),
            ('{"schema_version":2,"advisories":[]}', "schema_version 1"),
            ('{"schema_version":1,"advisories":[],"advisories":[]}', "Duplicate object fields"),
            ('{"schema_version":1,"advisories":[{"product":"private fixture","product":"App"}]}',
             "Duplicate object fields"),
            ('{"schema_version":1,"advisories":[],"ignored":NaN}', "Non-finite number"),
            ('{"schema_version":1,"advisories":[],"ignored":1e500}', "Non-finite number"),
            (json.dumps({"schema_version": 1, "advisories": [asdict(replacement), {"product": "App"}]}),
             "Missing required field"),
            (json.dumps({"schema_version": 1, "advisories": [dict(asdict(replacement), references=[1])]}),
             "references[0]"),
        ):
            with self.subTest(diagnostic=diagnostic, payload=payload):
                source.write_text(payload, encoding="utf-8")
                self.assertIn(diagnostic, self.failed_command(args))
                self.assertEqual(self.db.read_bytes(), before)
        with database(self.db, read_only=True) as connection:
            self.assertEqual(storage.get_catalog(connection)[0].advisory_id, original.advisory_id)

        source.write_text(json.dumps({"schema_version": 1, "advisories": [asdict(replacement)]}), encoding="utf-8")
        self.assertEqual(main(args), 0)
        with database(self.db, read_only=True) as connection:
            self.assertEqual([item.advisory_id for item in storage.get_catalog(connection)],
                             [replacement.advisory_id])
