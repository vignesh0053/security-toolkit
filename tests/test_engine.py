from datetime import datetime, timedelta
import unittest
from unittest.mock import Mock, patch

from security_toolkit.core.engine import AssessmentEngine
from security_toolkit.scanners.windows.defender import DefenderScanner


class AssessmentEngineTests(unittest.TestCase):
    def test_scanner_failure_allows_other_scanners_to_finish(self):
        engine = AssessmentEngine()
        broken = Mock(scanner_id="broken")
        broken.scan.side_effect = RuntimeError("private diagnostic")
        other_platform = Mock(scanner_id="other")
        engine.register("windows", broken)
        engine.register("windows", DefenderScanner())
        engine.register("linux", other_platform)

        with patch(
            "security_toolkit.scanners.windows.defender._query_service_state", return_value=2
        ):
            result = engine.run("windows", limitations=["Test limitation"])

        other_platform.scan.assert_not_called()
        failure, = result.scanner_failures
        self.assertEqual(failure.scanner_id, "broken")
        self.assertEqual(failure.error_type, "RuntimeError")
        self.assertIsNone(failure.winerror)
        finding, = result.findings
        self.assertEqual(finding.status, "unknown")
        self.assertEqual(result.limitations, ["Test limitation"])
        for timestamp in (
            result.started_at, result.finished_at, failure.occurred_at,
            finding.observation.collected_at,
        ):
            self.assertEqual(datetime.fromisoformat(timestamp).utcoffset(), timedelta(0))
