# Security Toolkit · Windows V1

Private Python toolkit for authorized, local Windows endpoint assessments. The full scan collects configuration and inventory evidence, applies deterministic policy rules, and produces client reports. Use a stable, operator-assigned device pseudonym. The toolkit does not collect the hostname or hardware identifiers as device identifiers.

## Installation and Windows validation

From the repository root in PowerShell, use Python 3.12 or later. Native 64-bit Python is recommended. The core uses the standard library. The pip installation is needed only for PDF reports.

~~~powershell
py -3 -m venv .venv
$python = '.\.venv\Scripts\python.exe'
& $python -m pip install -r requirements-pdf.txt
& $python -m security_toolkit --version
& $python -m security_toolkit checks
& $python -m unittest discover -s tests -v
New-Item -ItemType Directory -Force output
~~~

Use a local, fixed-drive directory restricted to the assessment operator. Keep the directory and its parent path off UNC shares, mapped drives, redirected folders, and reparse points. The operator is responsible for selecting and verifying explicit CLI input and output locations. Under the intended standard account, run:

~~~powershell
& $python -m security_toolkit
& $python -m security_toolkit --format markdown
& $python -m security_toolkit scan --device-id lab-win01 --collection-scope scope-standard --db output\live.sqlite --output output\live-standard.json
$LASTEXITCODE
$run = Get-Content output\live-standard.json -Raw | ConvertFrom-Json
$run.coverage | Format-Table scanner_id, status, limitation
$run.scanner_failures | Format-Table scanner_id, error_type, winerror
& $python -m security_toolkit report --input output\live-standard.json --format pdf --output output\live-standard.pdf
~~~

In a separate elevated PowerShell session, if authorized:

~~~powershell
$python = '.\.venv\Scripts\python.exe'
$first = (Get-Content output\live-standard.json -Raw | ConvertFrom-Json).scan_id
& $python -m security_toolkit scan --device-id lab-win01 --collection-scope scope-elevated --db output\live.sqlite --baseline $first --output output\live-elevated.json
$LASTEXITCODE
$second = (Get-Content output\live-elevated.json -Raw | ConvertFrom-Json).scan_id
& $python -m security_toolkit compare --db output\live.sqlite $first $second
Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureLastUpdated
Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled
Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber
Get-Acl output\live-standard.json
~~~

Compare these results with the report, inspect the PDF pagination, and confirm unsupported or denied sources show incomplete coverage. Repeat on the client and Server editions in scope. Verify active and passive Defender modes on endpoints already configured for each mode. Elevation can affect current-user coverage and evidence availability. The automated suite mocks Windows sources and does not replace these live checks.

Scan prints the scan UUID. Select an explicit output path or a local database. Existing report files are protected from overwrite. The original commands still run the standalone Defender service check and emit schema version 1 JSON or Markdown to stdout. Full scans produce schema version 2.

| Exit code | Meaning |
| --- | --- |
| 0 | Command completed. Inspect findings for confirmed failures and items requiring review. |
| 1 | One or more selected scanners were partial, unavailable, unsupported, or failed. Available evidence is retained. For the standalone check, the service query failed. |
| 2 | Invalid usage, unavailable command or output, or a scan attempted on an unsupported OS. |

### Modules, history and reports

~~~powershell
& $python -m security_toolkit scan --device-id lab-win01 --modules posture network --output output\selected.json
& $python -m security_toolkit history --db output\live.sqlite
& $python -m security_toolkit history --db output\live.sqlite $first
& $python -m security_toolkit report --db output\live.sqlite --scan-id $second --baseline $first --format pdf --output output\client.pdf
& $python -m security_toolkit report --input output\live-standard.json --input output\other-device.json --format markdown --output output\combined.md
& $python -m security_toolkit remediate-track --db output\live.sqlite $second '<finding-key>' in_progress
~~~

The aggregate example expects another device's individual scan at the supplied path. Use repeatable --input or --scan-id arguments. Formats are json, markdown and pdf. Aggregate JSON wraps its assessments in an assessments array. A finding key is the check ID followed by a slash and its evidence record ID when present. Workflow states are open, in_progress, addressed and accepted. A stored scan defaults to the most recent earlier assessment for the same device. Use --baseline to select a different earlier assessment. Comparisons reject reversed chronology and incompatible assessment schemas. Changed scanner versions are listed as incompatible and excluded from inventory comparisons. A prior issue clears only when the baseline records the issue and the later scan records an explicit pass with matching policy, scanner version, collection scope where relevant, and complete coverage and supporting observations in both scans. Unresolved findings carry forward remediation workflow status. An explicit status on the later run takes precedence. If an intervening scan lacks comparable evidence, select an earlier complete baseline that records the issue to confirm resolution.

Use the optional `--collection-scope` label for comparisons of processes, scheduled tasks, Startup folders, startup registry entries, and uninstall inventory. Assign an opaque label to each Windows account and privilege context and reuse it only when that context matches. The scan stores the label in the schema-v2 snapshot. Use a pseudonym and keep account names and SIDs out of the label. The toolkit relies on the operator's label. Missing labels, including in older snapshots, and differing labels leave account-scoped differences unverified.

Existing SQLite files require no migration. Schema-v1 imports retain their original evidence requirements. Schema-v2 findings with explicit references must agree with the referenced inventory evidence and identify a recorded scanner execution. History confirms changes only when coverage on both sides supports the comparison. A first observation after incomplete baseline collection does not establish when the record appeared. When a stored or imported comparison lacks sufficient current-side coverage or matching evidence, its report classifies the change as unverified and retains the historical observations. Database retrieval leaves stored snapshots untouched. Workflow status comes from nested history, then top-level snapshot tracking, then explicit database updates. Later sources in that order take precedence for the same finding key. Establish a new baseline for the updated inventory scanners, which now use version 3, or version 4 for processes and Startup folders. The standalone Defender service scanner keeps its existing version. Duplicate rows remain in inventory. A duplicate ordinal identifies a row within one scan, so history flags ambiguous differences as unverified and omits paired evidence. Missing identity components and values changed by masking or truncation also make identity incomplete or ambiguous. Older snapshots may lack enough information to reconstruct the original identity. History and report reads require an existing database.

### Output failures and recovery

The toolkit renders a report before committing the assessment. With both `--db` and `--output`, it commits the SQLite assessment first, then publishes the report. SQLite and the filesystem do not share an atomic transaction. If a database operation fails, the toolkit rolls back the transaction and does not publish the report. A failed first write may leave an empty database file that a retry can initialize. Remediation tracking requires an existing assessment database.

If SQLite commits but report output fails, the scan exits with code 2 and identifies the saved scan UUID in a diagnostic. Regenerate the report from that UUID using a fresh destination. This does not collect the endpoint again. Pass the same report configuration if you want the same branding and evidence settings.

~~~powershell
& $python -m security_toolkit report --db output\live.sqlite --scan-id '<saved-scan-uuid>' --format json --output output\recovered.json
~~~

For report-only output, retry with an available destination after correcting the reported failure. A report is written and synced in a temporary file in the destination directory, then published with a hard link that refuses to replace an existing name. Use a local filesystem that supports hard links, such as NTFS on Windows. A filesystem or permission policy that rejects hard links causes publication to fail. On Windows, the temporary file and its published name use the destination directory's inherited ACL. Check directory access before collecting evidence. Existing database permissions are preserved.

Cleanup removes the operation's temporary file when the filesystem permits it. A process interruption or cleanup denial can leave a `.security-toolkit-*.tmp` file containing sensitive report data. After an interruption or cleanup error, check history and the destination before retrying. The final report can already exist if cleanup failed after publication. Power-loss durability and live Windows filesystem behavior have not been validated.

### Configuration

Pass --config with a local TOML file to scan or report. Change the policy version when revising the baseline. Defaults require firewall profiles and UAC enabled and check signature freshness when Defender reports normal active mode. System-volume BitLocker enforcement is opt-in. Enabled remote-access services absent from the approved list require review.

~~~toml
[policy]
version = "client-baseline-v1"
signature_max_days = 7
require_firewall = true
require_uac = true
require_system_bitlocker = true
approved_remote_access = ["rdp"]

[report]
client = "Client display name"
organization = "Assessment provider"
title = "Endpoint security assessment"
accent = "#214761"
include_evidence = true
~~~

Set `include_evidence = false` to omit finding evidence payloads, advisory evidence references, individual detection details, and inventory record IDs and values from historical changes in Markdown and PDF. These reports still include device pseudonyms, scope, coverage and limitations, finding and advisory summaries, and remediation tracking keys. Evidence suppression is not anonymization. Review summaries and configured text before sharing. JSON preserves the recorded assessment, including normalized observation values, evidence references, scanner execution records, advisory review metadata, histories, and workflow records. Field selection, masking, truncation, and collection limitations constrain that inventory. Client and organization names are optional.

The `report` command accepts individual schema-v1 and schema-v2 assessments from UTF-8 JSON or the local database. Minimal legacy imports can supply only `schema_version` and `findings`. Schema v2 requires device, scan, policy, timing, coverage, observation, failure, and limitation fields. Known nested records are checked before publication, including fields present in older imports. Duplicate JSON object fields and malformed records cause the command to exit with code 2. Aggregate JSON is an output format. To rebuild an aggregate, pass its individual assessments as separate inputs.

Markdown and PDF summarize findings, coverage, advisory reviews and local detections, and comparison and remediation status. With evidence enabled, they show finding evidence and selected historical evidence. Full inventory rows, raw detection and connector payloads, detailed advisory selectors and counters, and full comparison metadata remain in JSON. Coverage and limitations describe where conclusions are supported. Missing evidence, catalog entries, or detections leave the corresponding security state unverified.

Markdown is UTF-8 and glyph display depends on the reader's fonts. PDF uses ReportLab's built-in Western European fonts. Printable characters outside the supported Windows-1252 repertoire appear as code points, such as `[U+6F22]`. The PDF renderer does not provide bidirectional layout, complex-script shaping, or emoji glyphs. Long text wraps across pages, and each PDF page has a visible page number. Use JSON to retain exact values, including control characters and original whitespace.

### Offline advisories

Prepare a JSON file with schema_version set to 1 and an advisories array. Start with an empty array until you have reviewed vendor information. Each entry requires advisory_id, product, publisher, reviewed_on (ISO date), remediation, and a references array of HTTPS URLs. Optional fields include cves, min_inclusive, max_exclusive, architecture, and release. Versions use dotted numeric components. Windows OS entries use the OS caption, Microsoft as publisher, and build.revision for version matching.

Set the JSON boolean version_verified to true only when the cited vendor information establishes that the entire entered range applies to the exact product and publisher, any required selectors are specified, and no additional applicability criteria are needed. The default is false. A recognizable product with missing publisher evidence or a missing or unrecognized installed version is reported as unknown. An in-range match with missing architecture or release evidence is potentially applicable and lists the missing selectors. Ordinary uninstall entries do not supply architecture or release. Catalog import validates the entire replacement before opening the database for writing. Duplicate JSON object fields, unsupported schema versions, non-finite numbers, and malformed entries cause the command to fail and leave the previous catalog intact. The operator verifies the references and applicability data. Audit data retains provenance, supplied limitations, and the verification flag. A supplied applicability limitation prevents a high-confidence match. The advisory summary counts inventory-record and advisory pairs with evidence gaps. Inventory coverage and catalog scope are reported separately.

~~~powershell
& $python -m security_toolkit advisory-import --db output\live.sqlite output\reviewed-advisories.json
& $python -m security_toolkit scan --device-id lab-win01 --modules vulnerability --db output\live.sqlite --output output\vulnerabilities.json
~~~

Alternatively, pass --advisories with a reviewed file for one scan. There is no bundled live feed or background advisory fetching. An empty catalog or zero matches cannot establish patch completeness.

## Architecture and scope

| Area | Implementation |
| --- | --- |
| Engine and evidence | Platform registry, isolated scanner executions, typed evidence and findings, scanner version, collection time, policy version, scan UUID, and check coverage. |
| Posture | Defender service and protection state, real-time status, signature age and timestamp, tamper protection, firewall, OS and installed CBS updates, BitLocker, UAC, direct local administrator membership, and RDP. |
| Processes | PID, parent PID, executable name and verified local path, creation time, embedded certificate presence where available, and collection limitations. |
| Persistence | Run, RunOnce and Explorer Run keys, standard Startup folders, scheduled tasks, Windows services, and parsed executable references. |
| Network | OpenSSH and WinRM service state, WinRM registry policy, RDP configuration, firewall profiles, and local TCP and UDP endpoint metadata. |
| Vulnerabilities | Machine and current-user uninstall registry metadata, Windows build inventory, offline reviewed advisory matching, applicability confidence and remediation. |
| EDR | Read-only connector protocol and local Defender health and detection summaries with source severity where supplied. |
| History | SQLite snapshots, inventory differences, unresolved issues and explicit remediation tracking. |
| Reporting | Technical JSON and Markdown, branded and paginated ReportLab PDF, individual and aggregate output, and a future local AI summary interface. |

Windows collectors use fixed local queries. PowerShell uses the system executable, fixed arguments, no profile, no subprocess shell, and a timeout. The PowerShell runner applies a timeout per scanner, caps both captured streams, and kills and reaps the owned child when necessary. It does not manage a process tree. Inherited pipes can outlive the brief reader cleanup period, and the final wait for the owned child has no separate deadline. The standalone Defender service check uses query-only Service Control Manager access and closes native handles. Coverage distinguishes complete, partial, error, unsupported, unavailable and not_applicable independently of policy findings. Partial records list missing or invalid required fields where known. Unsupported sources describe a missing provider or command. Unavailable sources can reflect denied access or a provider that cannot be reached locally. Successful collection confirms only the specified evidence scope. Passive Defender and EDR block modes require review of the primary antivirus provider.

## Security, privacy and limitations

- This tool performs no active network probes, remote sessions, settings changes, quarantine or uploads. Tool output excludes process arguments, persistence command arguments, remote IPs, alert resource paths and personal file contents. Reports can contain administrator names, executable paths, local addresses and other sensitive metadata. Common profile path segments are masked.
- Reports, temporary files, SQLite data, and backups contain plaintext evidence unless the storage environment protects them. On Windows, new files inherit the directory ACL. The toolkit does not set or verify a private ACL. Use restricted local directories for inputs, outputs, databases, and backups. The toolkit checks selected paths before use. These checks and the subsequent opens or publications are separate operations, so parent path changes can affect where files are accessed. Keep artifacts under `output/` or `assessment-artifacts/`, client-specific configuration under `client-config/`, and local backups under `backups/` if storing them inside the checkout. These directories are ignored. Check release contents for artifacts written elsewhere.
- Process inventory provides metadata for investigation. It does not detect malware. Embedded certificate inspection requires a conventional drive-letter path, a fixed drive corroborated by the local Windows volume provider, and a component-by-component reparse-point check. Skipped inspections make coverage partial and omit the unverified executable path. New records retain certificate presence without the certificate subject. Catalog signatures, integrity, chains, revocation, and publisher authenticity are outside scope.
- Process history requires a PID and a creation timestamp with an offset. An unavailable executable path or creation time still leaves other available process evidence intact. Scheduled task inventory retains supported executable references and counts unsupported action types and missing action details as partial coverage.
- Startup collection is limited to the standard current-user and common folders on the system volume. Redirected layouts and reparse points are skipped with coverage limitations. Startup enumeration uses file metadata and leaves shortcuts unopened. The path checks and subsequent opens are separate operations. A directory entry or drive mapping can change between those operations, so filesystem isolation is not guaranteed.
- OS and installed CBS hotfix metadata cannot establish which updates are available or whether a particular lifecycle program applies. Software inventory omits MSIX, portable software and installs without uninstall entries. Advisory data is supplied and verified by the operator.
- WinRM settings and local listener metadata do not establish network reachability or effective remote authentication. Defender alerts reflect locally retained detection history. The local connector does not provide full commercial EDR detection coverage. Third-party protection and cloud EDR are outside scope. A passing report describes only the evaluated controls and observed evidence.

Report and catalog inputs should come from trusted local sources. The toolkit reads entire input files and builds report output in memory. Size batches for the memory available, especially for aggregate PDF. Recorded inventory reflects the selected sources and collection scope at the time of the scan.

Native Windows validation and Python 3.12 runtime acceptance remain pending.

## Fedora development

~~~sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-pdf.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python -W error -m compileall -q -f security_toolkit tests
.venv/bin/python -m security_toolkit checks
.venv/bin/python -m security_toolkit scan --device-id fedora-test --output output/rejected.json
~~~

The final command should exit 2 before collection and create no report. Offline history and report generation work on Fedora.

[Defender running modes](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-windows) · [Defender PowerShell](https://learn.microsoft.com/powershell/module/defender/) · [RDP settings](https://learn.microsoft.com/en-us/windows/win32/termserv/win32-terminalservicesetting) · [CBS hotfix coverage](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-hotfix) · [Embedded certificates](https://learn.microsoft.com/dotnet/api/system.security.cryptography.x509certificates.x509certificate.createfromsignedfile) · [ReportLab guide](https://www.reportlab.com/docs/reportlab-userguide.pdf)
