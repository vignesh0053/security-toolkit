"""Local remote-access configuration and transport endpoint metadata."""

from ...core.models import FindingKind, FindingStatus
from .inventory import InventoryScanner, finding
from .posture import RDP, scanners as posture_scanners

SERVICES = """
foreach ($name in @('sshd','WinRM')) {
    $service = Get-CimInstance Win32_Service -Filter "Name = '$name'"
    [pscustomobject]@{
        Service=$name; State=if ($service) { $service.State } else { 'Absent' }
        StartMode=$service.StartMode
    }
}
"""
WINRM = r"""
foreach ($path in @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service',
                    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WSMAN\Service')) {
    if (Test-Path -LiteralPath $path) {
        $p = Get-ItemProperty -LiteralPath $path
        [pscustomobject]@{ Location=$path; AllowAutoConfig=$p.AllowAutoConfig; AllowUnencryptedTraffic=$p.AllowUnencryptedTraffic }
    }
}
"""
TCP = """
$seen = @{}
Get-NetTCPConnection | Where-Object { $_.State -in @('Listen','Established') } | ForEach-Object {
    $key = '{0}|{1}|{2}|{3}' -f $_.LocalAddress, $_.LocalPort, $_.OwningProcess, $_.State
    if (!$seen.ContainsKey($key)) {
        $seen[$key] = $true
        [pscustomobject]@{Address=$_.LocalAddress; Port=$_.LocalPort; PID=$_.OwningProcess; State=[string]$_.State}
    }
}
"""
UDP = "Get-NetUDPEndpoint | Select-Object @{n='Address';e={$_.LocalAddress}}, @{n='Port';e={$_.LocalPort}}, @{n='PID';e={$_.OwningProcess}}"


def evaluate(policy, record):
    e = record.observation.evidence
    service = str(e.get("Service", "rdp")).casefold()
    if service == "rdp":
        enabled = {0: False, 1: True}.get(e["Enabled"])
    else:
        enabled = True if e["State"] == "Running" or e["StartMode"] == "Auto" else (
            False if e["State"] == "Absent" or (e["State"] == "Stopped" and e["StartMode"] in ("Manual", "Disabled")) else None
        )
    approved = service in policy.approved_remote_access
    status = FindingStatus.UNKNOWN if enabled is None else (
        FindingStatus.NEEDS_REVIEW if enabled and not approved else FindingStatus.PASS
    )
    summary = (
        f"{service} is enabled or configured for automatic start and is absent from the approved service list."
        if status == FindingStatus.NEEDS_REVIEW else f"{service} remote-access policy check."
    )
    return [finding(record, service, status, summary, kind=FindingKind.POLICY_VIOLATION,
                    remediation="Confirm authorization and intended access scope."
                    if status == FindingStatus.NEEDS_REVIEW else "")]


def rdp_scanner(policy):
    return InventoryScanner("windows.network.rdp", "Win32_TerminalServiceSetting", RDP,
                            ("Setting", "Enabled", "PolicySource"), ("Setting",),
                            lambda record: evaluate(policy, record), require_rows=True, required=(("Enabled", int),),
                            validators=(("Enabled", lambda value: value in (0, 1)),))


def scanners(policy):
    return [
        rdp_scanner(policy),
        InventoryScanner("windows.network.services", "Win32_Service", SERVICES,
                         ("Service", "State", "StartMode"), ("Service",),
                         lambda record: evaluate(policy, record), require_rows=True,
                         expected=("Service", ("WinRM", "sshd")), required=(("Service", str), ("State", str)),
                         row_requirements=lambda e: () if e["State"] == "Absent" else (("StartMode", str),)),
        InventoryScanner("windows.network.winrm", "WinRM service registry configuration", WINRM,
                         ("Location", "AllowAutoConfig", "AllowUnencryptedTraffic"), ("Location",),
                         required=(("Location", str), ("AllowAutoConfig", int),
                                   ("AllowUnencryptedTraffic", int)),
                         validators=(("AllowAutoConfig", lambda value: value in (0, 1)),
                                     ("AllowUnencryptedTraffic", lambda value: value in (0, 1))),
                         empty_not_applicable=True),
        InventoryScanner("windows.network.tcp", "Get-NetTCPConnection", TCP,
                         ("Address", "Port", "PID", "State"), ("Address", "Port", "PID", "State"),
                         required=(("Address", str), ("Port", int), ("PID", int), ("State", str))),
        InventoryScanner("windows.network.udp", "Get-NetUDPEndpoint", UDP,
                         ("Address", "Port", "PID"), ("Address", "Port", "PID"),
                         required=(("Address", str), ("Port", int), ("PID", int))),
        next(item for item in posture_scanners(policy) if item.scanner_id == "windows.posture.firewall"),
    ]
