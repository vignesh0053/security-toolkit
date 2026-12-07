"""Read uninstall metadata without Windows Installer consistency checks."""

from .inventory import InventoryScanner

UNINSTALL = r"""
foreach ($scope in @('LocalMachine','CurrentUser')) {
    foreach ($view in @('Registry64','Registry32')) {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($scope, $view)
        try {
            $uninstall = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall')
            if (!$uninstall) { continue }
            try {
                foreach ($id in $uninstall.GetSubKeyNames()) {
                    $key = $uninstall.OpenSubKey($id)
                    if (!$key) { continue }
                    try {
                        $name = $key.GetValue('DisplayName')
                        if (!$name) { continue }
                        # InstallSource can contain authenticated URLs, shares or user paths.
                        # Record only its category.
                        $src = [string]$key.GetValue('InstallSource')
                        $sourceKind = if ($src -match '^\\\\') { 'network_share' }
                            elseif ($src -match '^\w+://') { 'url' }
                            elseif ($src -match '^[A-Za-z]:\\') { 'drive_path' }
                            elseif ($src) { 'other' }
                        [pscustomobject]@{
                            Scope=$scope; View=$view; Key=$id; Name=$name
                            Publisher=$key.GetValue('Publisher'); Version=$key.GetValue('DisplayVersion')
                            InstallationSource=$sourceKind
                        }
                    } finally { $key.Dispose() }
                }
            } finally { $uninstall.Dispose() }
        } finally { $base.Dispose() }
    }
}
"""


def scanners():
    return [InventoryScanner(
        "windows.software.uninstall", "Windows uninstall registry, machine and current user",
        UNINSTALL, ("Scope", "View", "Key", "Name", "Publisher", "Version", "InstallationSource"),
        ("Scope", "View", "Key"), require_rows=True,
        required=(("Scope", str), ("View", str), ("Key", str), ("Name", str),
                  ("Publisher", str), ("Version", str)),
    )]
