"""Fixed PowerShell helpers for optional local filesystem inspection."""

LOCAL_PATHS = r"""
$verifiedDrives = @{}
function Get-LocalPathState([string]$path, [bool]$directory) {
    # Reject alternate namespaces and ambiguous components before querying a drive or path.
    if ($path -notmatch '^[A-Za-z]:\\[^\\]' -or $path.Substring(3) -match '[:/<>"|?*\x00-\x1f]') {
        return 'unsafe_path'
    }
    $parts = $path.Substring(3).Split('\')
    foreach ($part in $parts) {
        if (!$part -or $part -match '[. ]$' -or
            $part -match '^(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?: *\.|$)') {
            return 'unsafe_path'
        }
    }

    $root = $path.Substring(0, 3)
    try {
        if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) {
            return 'nonlocal_drive'
        }
        # Also require the local volume provider to recognize the drive letter.
        if (!$verifiedDrives.ContainsKey($root)) {
            $drive = $root.Substring(0, 2)
            $volumes = @(Get-CimInstance -ClassName Win32_Volume -Filter "DriveLetter = '$drive' AND DriveType = 3")
            $verifiedDrives[$root] = $volumes.Count -eq 1
        }
        if (!$verifiedDrives[$root]) { return 'unverified_drive' }
    } catch {
        $verifiedDrives[$root] = $false
        return 'unverified_drive'
    }

    # Inspect each component before asking the filesystem about anything below it.
    $candidate = $root
    try {
        $attributes = [IO.File]::GetAttributes($candidate)
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return 'reparse_point' }
        for ($index = 0; $index -lt $parts.Length; $index++) {
            $candidate = [IO.Path]::Combine($candidate, $parts[$index])
            $attributes = [IO.File]::GetAttributes($candidate)
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) { return 'reparse_point' }
            $isDirectory = [bool]($attributes -band [IO.FileAttributes]::Directory)
            if ($isDirectory -ne ($directory -or $index -lt ($parts.Length - 1))) {
                return 'unexpected_path_type'
            }
        }
    } catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
        return 'missing_path'
    } catch {
        return 'path_unavailable'
    }
    return 'verified'
}
"""
