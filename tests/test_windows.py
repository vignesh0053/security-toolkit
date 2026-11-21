import unittest
from unittest.mock import patch

from security_toolkit.core.models import FindingStatus
from security_toolkit.scanners.windows.defender import DefenderScanner, _query_service_state


class DefenderScannerTests(unittest.TestCase):
    def test_service_states(self):
        cases = [
            (1, FindingStatus.FAIL, "stopped"),
            (2, FindingStatus.UNKNOWN, "start_pending"),
            (3, FindingStatus.UNKNOWN, "stop_pending"),
            (4, FindingStatus.PASS, "running"),
            (5, FindingStatus.UNKNOWN, "continue_pending"),
            (6, FindingStatus.UNKNOWN, "pause_pending"),
            (7, FindingStatus.FAIL, "paused"),
            (None, FindingStatus.FAIL, "absent"),
            (99, FindingStatus.UNKNOWN, "unrecognized"),
        ]
        for state, expected_status, expected_state in cases:
            with self.subTest(state=state), patch(
                "security_toolkit.scanners.windows.defender._query_service_state",
                return_value=state,
            ) as query:
                finding, = DefenderScanner().scan()
                query.assert_called_once_with("WinDefend")
                self.assertEqual(finding.check_id, "windows.defender.service_status")
                self.assertEqual(finding.platform, "windows")
                self.assertEqual(finding.status, expected_status)
                self.assertEqual(finding.observation.observed_state, expected_state)
                self.assertEqual(finding.observation.source, "Windows Service Control Manager")
                expected_evidence = {"service": "WinDefend"}
                if state is not None:
                    expected_evidence["state_code"] = state
                self.assertEqual(finding.observation.evidence, expected_evidence)


class ServiceQueryTests(unittest.TestCase):
    def test_query_requests_read_only_access_and_closes_handles(self):
        with patch("security_toolkit.scanners.windows.defender.ctypes.WinDLL", create=True) as load:
            api = load.return_value
            api.OpenSCManagerW.return_value = 101
            api.OpenServiceW.return_value = 102

            def query_status(handle, status_pointer):
                self.assertEqual(handle, 102)
                status_pointer._obj.current_state = 4
                return 1

            api.QueryServiceStatus.side_effect = query_status
            self.assertEqual(_query_service_state("WinDefend"), 4)
            api.OpenSCManagerW.assert_called_once_with(None, None, 0x0001)
            api.OpenServiceW.assert_called_once_with(101, "WinDefend", 0x0004)
            self.assertEqual(
                [call.args for call in api.CloseServiceHandle.call_args_list],
                [(102,), (101,)],
            )
