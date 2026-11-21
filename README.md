# Security Toolkit

A private Python toolkit for authorized, read-only enterprise endpoint
assessments. Windows is the first assessment platform. macOS and Linux
collectors are planned. The shared engine and mocked tests run on Fedora.

## Run on Windows

Use Python 3.12 or newer from the repository root. The toolkit uses the Python
standard library.

```powershell
python -m security_toolkit
python -m security_toolkit --format markdown
```

The CLI queries the local Microsoft Defender Antivirus service (`WinDefend`)
through the Windows Service Control Manager with query-only service access.
It writes the requested report to standard output. Collectors must be local and
read-only, minimize evidence, and avoid collecting file contents or credentials.
Any future subprocess calls must use argument lists, explicit timeouts, and
`shell=False`. This milestone uses no subprocesses.

| Exit code | Meaning |
| --- | --- |
| `0` | All scanners completed. Inspect the findings for issues or unknown states. |
| `1` | At least one scanner failed. The report includes any results collected successfully. |
| `2` | Unsupported platform or invalid CLI arguments. |

## JSON schema version 1

The default output is a single JSON object. All timestamps are ISO 8601 in UTC.

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | Report schema version |
| `platform` | string | Assessed platform |
| `started_at`, `finished_at` | strings | Assessment timestamps |
| `findings` | array of objects | Deterministic findings with supporting observations |
| `scanner_failures` | array of objects | Scanner execution errors |
| `limitations` | array of strings | Scope and interpretation limits |

Each finding contains `check_id`, `platform`, `status`, `kind`, `summary`, and
`observation`. The observation contains `source`, `collected_at`,
`observed_state`, and an `evidence` object with string or integer values.
Defender evidence includes the service name and the numeric state code when
Windows returns one.

| Defender status | Observation |
| --- | --- |
| `pass` | Running |
| `fail` | Stopped, paused, or absent |
| `unknown` | Transitional or unrecognized state |

The Defender finding uses the `control_check` kind. The schema also supports
`policy_violation` and `suspicious_observation` for future checks. A scanner
failure contains `scanner_id`, `occurred_at`, `error_type`, and `winerror`
(an integer or null). Exception messages are omitted from reports.

The Markdown report distinguishes verified control issues, policy violations,
suspicious observations, unknown states, passing checks, scanner failures, and
limitations. The Defender check covers service state only. Protection settings,
signature freshness, client policy compliance, and malware presence are outside
its scope.

## Repository layout

- `core/` defines observations, findings, scanner registration, execution, and results.
- `scanners/base.py` defines the interface for platform scanners.
- `scanners/windows/defender.py` collects and assesses the Defender service state.
- `reporting.py` renders results as JSON and Markdown.
- `cli.py` selects the local platform and report format.

Software advisory matching, PDF reports, local AI explanations, and read-only
EDR integrations are planned for later milestones.

## Run tests

```sh
python3 -m unittest discover -s tests -v
```

The tests mock Windows API access and can run on Fedora.
