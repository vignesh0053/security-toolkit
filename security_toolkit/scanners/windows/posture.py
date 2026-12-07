"""Local Windows posture observations and policy checks."""

from datetime import datetime

from ...config import Policy
from ...core.models import FindingStatus
from .inventory import InventoryScanner, finding, require_true

DEFENDER = """
Get-MpComputerStatus | ForEach-Object {
    $updated = $_.AntivirusSignatureLastUpdated
    [pscustomobject]@{
        Component = "Defender"
        Mode = $_.AMRunningMode
        AntivirusEnabled = $_.AntivirusEnabled
        RealTimeProtectionEnabled = $_.RealTimeProtectionEnabled
        SignatureAge = $_.AntivirusSignatureAge
        SignatureVersion = $_.AntivirusSignatureVersion
        SignatureUpdated = if ($updated -and $updated.Year -gt 1900) {
            $updated.ToUniversalTime().ToString('o')
        }
        TamperProtected = $_.IsTamperProtected
    }
}
"""
OS = r"""
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$nt = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
[pscustomobject]@{
    Caption = $os.Caption; Version = $os.Version; Build = $os.BuildNumber
    Revision = $nt.UBR; Release = $nt.DisplayVersion; Architecture = $os.OSArchitecture
}
"""
FIREWALL = "Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled, DefaultInboundAction | ForEach-Object { [pscustomobject]@{Name=$_.Name; Enabled=[string]$_.Enabled; DefaultInboundAction=[string]$_.DefaultInboundAction} }"
RDP = """
$ts = Get-CimInstance -Namespace 'root/cimv2/TerminalServices' -ClassName Win32_TerminalServiceSetting
[pscustomobject]@{ Setting='RDP'; Enabled=$ts.AllowTSConnections; PolicySource=$ts.PolicySourceAllowTSConnections }
"""


def defender_requirements(evidence):
    mode = evidence.get("Mode")
    if isinstance(mode, str) and mode.casefold() == "normal":
        return (("AntivirusEnabled", bool), ("RealTimeProtectionEnabled", bool),
                ("SignatureAge", int), ("SignatureVersion", str), ("SignatureUpdated", str))
    return ()


def valid_signature_age(age):
    return type(age) is int and 0 <= age < 65535


def valid_signature_timestamp(value):
    try:
        return datetime.fromisoformat(value).utcoffset() is not None
    except (TypeError, ValueError):
        return False


def defender_rules(policy, record):
    e = record.observation.evidence
    mode = (e["Mode"] or "").casefold() if isinstance(e["Mode"], str) else ""
    if "passive" in mode or mode == "edr block mode":
        return [finding(
            record, "protection_mode", FindingStatus.NEEDS_REVIEW,
            "Defender reports passive or EDR block mode. Confirm the primary antivirus provider.",
        )]
    if mode != "normal":
        return [finding(record, "protection_mode", FindingStatus.UNKNOWN,
                        "Defender active protection mode could not be confirmed.")]
    findings = [
        require_true(record, "antivirus_enabled", e["AntivirusEnabled"], required=True,
                     remediation="Review Defender health and the approved antivirus baseline."),
        require_true(record, "real_time_protection", e["RealTimeProtectionEnabled"], required=True,
                     remediation="Review Defender real-time protection policy and health."),
    ]
    age = e["SignatureAge"]
    fresh = age <= policy.signature_max_days if valid_signature_age(age) else None
    findings.append(require_true(
        record, "signature_freshness", fresh, required=True,
        remediation="Review the configured Defender security intelligence update channel.",
    ))
    return findings


def firewall_rule(policy, record):
    value = record.observation.evidence["Enabled"]
    enabled = {"true": True, "false": False}.get(str(value).casefold())
    return [require_true(record, "profile_enabled", enabled, required=policy.require_firewall,
                         remediation="Review the effective firewall profile and approved exceptions.")]


def scanners(policy: Policy):
    return [
        InventoryScanner("windows.posture.defender", "Get-MpComputerStatus", DEFENDER,
                         ("Mode", "AntivirusEnabled", "RealTimeProtectionEnabled", "SignatureAge",
                          "SignatureVersion", "SignatureUpdated", "TamperProtected"),
                         ("Component",), lambda record: defender_rules(policy, record), require_rows=True,
                         required=(("Mode", str),), row_requirements=defender_requirements,
                         validators=(("SignatureAge", valid_signature_age),
                                     ("SignatureUpdated", valid_signature_timestamp))),
        InventoryScanner("windows.posture.firewall", "Get-NetFirewallProfile ActiveStore",
                         FIREWALL, ("Name", "Enabled", "DefaultInboundAction"), ("Name",),
                         lambda record: firewall_rule(policy, record), require_rows=True,
                         required=(("Name", str), ("Enabled", str)),
                         validators=(("Enabled", lambda value: value.casefold() in ("true", "false")),),
                         expected=("Name", ("Domain", "Private", "Public"))),
        InventoryScanner("windows.posture.os", "Win32_OperatingSystem and Windows version registry",
                         OS, ("Caption", "Version", "Build", "Revision", "Release", "Architecture"),
                         ("Architecture",), require_rows=True,
                         required=(("Caption", str), ("Version", str), ("Build", str),
                                   ("Revision", int), ("Architecture", str))),
        InventoryScanner("windows.posture.updates", "Win32_QuickFixEngineering",
                         """
Get-CimInstance -ClassName Win32_QuickFixEngineering | ForEach-Object {
    [pscustomobject]@{
        KB=$_.HotFixID; Description=$_.Description; InstalledOn=[string]$_.InstalledOn
    }
}
""", ("KB", "Description", "InstalledOn"), ("KB",), required=(("KB", str),)),
        InventoryScanner("windows.posture.bitlocker", "Get-BitLockerVolume",
                         """
Get-BitLockerVolume | ForEach-Object {
    [pscustomobject]@{
        Volume=$_.MountPoint; Type=[string]$_.VolumeType
        Protection=[string]$_.ProtectionStatus; Status=[string]$_.VolumeStatus
        EncryptedPercent=$_.EncryptionPercentage
    }
}
""", ("Volume", "Type", "Protection", "Status", "EncryptedPercent"), ("Volume",),
                         lambda r: [require_true(
                             r, "system_protection",
                             {"On": True, "Off": False}.get(r.observation.evidence["Protection"]),
                             required=policy.require_system_bitlocker,
                             remediation="Review OS-volume BitLocker protection and recovery policy.",
                         )] if r.observation.evidence["Type"] == "OperatingSystem" else [],
                         require_rows=True, expected=("Type", ("OperatingSystem",)),
                         required=(("Volume", str), ("Type", str), ("Protection", str),
                                   ("Status", str), ("EncryptedPercent", int)),
                         validators=(("Protection", lambda value: value in ("On", "Off")),
                                     ("EncryptedPercent", lambda value: 0 <= value <= 100))),
        InventoryScanner("windows.posture.uac", "Windows UAC policy registry",
                         r"""
$p = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
[pscustomobject]@{Setting='UAC'; EnableLUA=$p.EnableLUA; AdminPrompt=$p.ConsentPromptBehaviorAdmin; SecureDesktop=$p.PromptOnSecureDesktop}
""", ("Setting", "EnableLUA", "AdminPrompt", "SecureDesktop"), ("Setting",),
                         lambda r: [require_true(
                             r, "enabled", {0: False, 1: True}.get(r.observation.evidence["EnableLUA"]),
                             required=policy.require_uac,
                             remediation="Review EnableLUA and the approved UAC policy.",
                         )], require_rows=True, required=(("EnableLUA", int),),
                         validators=(("EnableLUA", lambda value: value in (0, 1)),)),
        InventoryScanner("windows.posture.administrators", "Get-LocalGroupMember SID S-1-5-32-544",
                         """
Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object {
    [pscustomobject]@{Name=$_.Name; Type=[string]$_.ObjectClass; PrincipalSource=[string]$_.PrincipalSource}
}
""", ("Name", "Type", "PrincipalSource"), ("Name",), required=(("Name", str), ("Type", str))),
    ]
