"""Local Defender protection health and detection summaries."""

from ...core.models import CollectionStatus, ScannerOutput
from ...edr import EDRSnapshot, defender_snapshot
from .inventory import InventoryScanner
from .posture import DEFENDER

DETECTIONS = """
$catalog = @{}
$severityError = $null
try {
    Get-MpThreat | ForEach-Object { $catalog[[string]$_.ThreatID] = $_.SeverityID }
} catch { $severityError = $_ }
Get-MpThreatDetection | ForEach-Object {
    $id = [string]$_.ThreatID
    $detected = $_.InitialDetectionTime
    [pscustomobject]@{
        DetectionID=[string]$_.DetectionID; ThreatID=$id
        DetectedAt=if ($detected) { $detected.ToUniversalTime().ToString('o') }
        Severity=if ($catalog.ContainsKey($id) -and $null -ne $catalog[$id]) { [string]$catalog[$id] }
        CollectionError=if ($severityError -or !$catalog.ContainsKey($id) -or $null -eq $catalog[$id]) { 'severity_source_unavailable' }
    }
}
if ($severityError) { throw $severityError }
"""


def scanners():
    return [
        InventoryScanner("windows.edr.defender.health", "Get-MpComputerStatus", DEFENDER,
                         ("Mode", "AntivirusEnabled", "RealTimeProtectionEnabled", "TamperProtected"),
                         ("Component",), require_rows=True,
                         required=(("Mode", str), ("AntivirusEnabled", bool),
                                   ("RealTimeProtectionEnabled", bool), ("TamperProtected", bool))),
        InventoryScanner("windows.edr.defender.alerts", "Get-MpThreatDetection and Get-MpThreat",
                         DETECTIONS, ("DetectionID", "ThreatID", "DetectedAt", "Severity",
                                      "CollectionError"), ("DetectionID",), required=(("DetectionID", str), ("DetectedAt", str))),
    ]


class DefenderConnector:
    connector_id = "windows.defender.local"

    def collect(self) -> EDRSnapshot:
        outputs = []
        errors = []
        available = False
        for scanner in scanners():
            try:
                output = scanner.scan()
                available |= output.status in (CollectionStatus.COMPLETE, CollectionStatus.PARTIAL)
                if output.limitation:
                    errors.append(f"{scanner.scanner_id}: {output.limitation}")
            except Exception as error:
                errors.append(f"{scanner.scanner_id}: {type(error).__name__}")
                output = ScannerOutput([], [])
            outputs.append(output)
        return EDRSnapshot(self.connector_id, available, tuple(outputs[0].observations),
                           defender_snapshot(outputs[1]), tuple(errors))
