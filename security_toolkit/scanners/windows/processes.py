"""Process inventory with optional local embedded-signature inspection."""

from ...core.models import has_timestamp_offset
from .inventory import InventoryScanner
from .local_paths import LOCAL_PATHS

QUERY = LOCAL_PATHS + r"""
Get-CimInstance -ClassName Win32_Process | ForEach-Object {
    $path = $_.ExecutablePath
    $safePath = $null
    $status = 'not_inspected'
    $errorKind = 'path_unavailable'
    if ($path) {
        $errorKind = Get-LocalPathState $path $false
        if ($errorKind -eq 'verified') {
            $safePath = $path
            $errorKind = $null
            try {
                $certificate = [Security.Cryptography.X509Certificates.X509Certificate]::CreateFromSignedFile($safePath)
                try {
                    $status = 'embedded_certificate_present'
                } finally { $certificate.Dispose() }
            } catch {
                $status = 'embedded_certificate_unavailable'
                $errorKind = 'embedded_certificate_unavailable'
            }
        }
    }
    [pscustomobject]@{
        PID=$_.ProcessId; ParentPID=$_.ParentProcessId; Name=$_.Name
        Path=$safePath; Created=if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') }
        Signature=$status; CollectionError=$errorKind
    }
}
"""


def scanners():
    return [
        InventoryScanner("windows.processes", "Win32_Process", QUERY,
                         ("PID", "ParentPID", "Name", "Path", "Created", "Signature",
                          "CollectionError"), ("PID", "Created"), require_rows=True, version="4",
                         required=(("PID", int), ("ParentPID", int), ("Name", str), ("Path", str),
                                   ("Created", str)),
                         validators=(("PID", lambda pid: pid >= 0), ("Created", has_timestamp_offset)))
    ]
