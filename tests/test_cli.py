from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import unittest
from unittest.mock import patch

from security_toolkit.cli import main

QUERY = "security_toolkit.scanners.windows.defender._query_service_state"


class CliTests(unittest.TestCase):
    def test_windows_outputs_findings_as_json(self):
        with (
            patch("security_toolkit.cli.sys.platform", "win32"),
            patch(QUERY, return_value=4),
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(main([]), 0)

        report = json.loads(output.getvalue())
        finding, = report["findings"]
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(finding["status"], "pass")
        self.assertEqual(finding["observation"]["observed_state"], "running")
        self.assertEqual(
            finding["observation"]["evidence"], {"service": "WinDefend", "state_code": 4}
        )

    def test_markdown_shows_scanner_failure_without_raw_error(self):
        error = OSError("private diagnostic")
        error.winerror = 5
        with (
            patch("security_toolkit.cli.sys.platform", "win32"),
            patch(QUERY, side_effect=error),
            redirect_stdout(StringIO()) as output,
        ):
            self.assertEqual(main(["--format", "markdown"]), 1)

        report = output.getvalue()
        for text in ("## Scanner failures", "Windows error 5", "## Limitations"):
            self.assertIn(text, report)
        self.assertNotIn("private diagnostic", report)

    def test_unsupported_platform_does_not_run_scanner(self):
        with (
            patch("security_toolkit.cli.sys.platform", "linux"),
            patch(QUERY) as query,
            redirect_stderr(StringIO()) as error,
            self.assertRaises(SystemExit) as caught,
        ):
            main([])

        self.assertEqual(caught.exception.code, 2)
        self.assertIn("require Windows", error.getvalue())
        query.assert_not_called()
