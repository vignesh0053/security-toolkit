"""Read local startup, task and service metadata without recording arguments."""

from ...core.models import FindingKind, FindingStatus
from .inventory import InventoryScanner, finding
from .local_paths import LOCAL_PATHS

REFERENCE = r"""
function Get-ExecutableReference([string]$value) {
    if (!$value) { return $null }
    if ($value -match '^\s*"([^"=\r\n]+\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|sys))"') { return $Matches[1] }
    if ($value -match '^\s*([^\s"=]+\.(?:exe|com|bat|cmd|ps1|vbs|js|dll|sys))(?=\s|$)') { return $Matches[1] }
    return '[unparsed]'
}
"""
RUN = REFERENCE + r"""
foreach ($hive in @('HKLM:', 'HKCU:')) {
    foreach ($base in @('SOFTWARE\Microsoft\Windows\CurrentVersion',
                        'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion')) {
        foreach ($key in @('Run','RunOnce','Policies\Explorer\Run')) {
            $path = "$hive\$base\$key"
            if (Test-Path -LiteralPath $path) {
                $item = Get-Item -LiteralPath $path
                foreach ($name in $item.GetValueNames()) {
                    $value = $item.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
                    [pscustomobject]@{Location=$path; Name=$name; Executable=Get-ExecutableReference ([string]$value)}
                }
            }
        }
    }
}
"""
FOLDERS = LOCAL_PATHS + r"""
$systemRoot = [IO.Path]::GetPathRoot([Environment]::SystemDirectory)
$profileRoot = $systemRoot + 'Users\'
$profile = [Environment]::GetFolderPath('UserProfile', [Environment+SpecialFolderOption]::DoNotVerify)
foreach ($scope in @('Startup','CommonStartup')) {
    $path = [Environment]::GetFolderPath($scope, [Environment+SpecialFolderOption]::DoNotVerify)
    $expected = if ($scope -eq 'Startup') {
        if ($profile -and $profile.StartsWith($profileRoot, [StringComparison]::OrdinalIgnoreCase) -and
            $profile.Substring($profileRoot.Length) -match '^[^\\/]+$') {
            $profile + '\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        }
    } else {
        $systemRoot + 'ProgramData\Microsoft\Windows\Start Menu\Programs\Startup'
    }
    $state = if (!$path -or !$systemRoot -or $path -ne $expected -or
        !$path.StartsWith($systemRoot, [StringComparison]::OrdinalIgnoreCase)) {
        'redirected_startup_path'
    } else {
        Get-LocalPathState $path $true
    }
    if ($state -eq 'missing_path') { continue }
    if ($state -ne 'verified') {
        [pscustomobject]@{Scope=$scope; Name='[unavailable]'; CollectionError=$state}
        continue
    }

    try {
        foreach ($item in [IO.DirectoryInfo]::new($path).EnumerateFileSystemInfos()) {
            $attributes = $item.Attributes
            if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
                [pscustomobject]@{Scope=$scope; Name='[unavailable]'; CollectionError='startup_reparse_entry'}
            } elseif (!($attributes -band [IO.FileAttributes]::Directory)) {
                [pscustomobject]@{Scope=$scope; Name=$item.Name; Extension=$item.Extension; Modified=$item.LastWriteTimeUtc.ToString('o')}
            }
        }
    } catch {
        [pscustomobject]@{Scope=$scope; Name='[unavailable]'; CollectionError='startup_path_unavailable'}
    }
}
"""
TASKS = REFERENCE + """
Get-ScheduledTask | ForEach-Object {
    $task = $_
    $actions = @($task.Actions)
    $unsupported = @()
    $unavailable = 0
    $executables = @(foreach ($action in $actions) {
        $kind = $action.CimClass.CimClassName
        if ($kind -eq 'MSFT_TaskExecAction' -and $action.Execute) {
            $reference = Get-ExecutableReference ('"' + $action.Execute.Trim('"') + '"')
            if ($reference -eq '[unparsed]') { $unavailable++ }
            $reference
        } elseif (!$kind -or $kind -eq 'MSFT_TaskExecAction') {
            $unavailable++
        } else {
            $type = switch ($kind) {
                'MSFT_TaskComHandlerAction' { 'com_handler' }
                'MSFT_TaskEmailAction' { 'email' }
                'MSFT_TaskShowMessageAction' { 'show_message' }
                default { 'other' }
            }
            $unsupported += $type
        }
    })
    [pscustomobject]@{
        Path=$task.TaskPath; Name=$task.TaskName; State=[string]$task.State
        Enabled=$task.Settings.Enabled; Executables=$executables -join ' | '
        Registered=$task.Date; ActionCount=$actions.Count
        UnsupportedActionCount=$unsupported.Count
        UnsupportedActionTypes=($unsupported | Sort-Object -Unique) -join ', '
        UnavailableActionCount=$unavailable
    }
}
"""
SERVICES = REFERENCE + """
Get-CimInstance -ClassName Win32_Service | ForEach-Object {
    [pscustomobject]@{
        Name=$_.Name; State=$_.State; StartMode=$_.StartMode
        Executable=Get-ExecutableReference $_.PathName
    }
}
"""


def review(record):
    return [finding(record, "unparsed_reference", FindingStatus.NEEDS_REVIEW,
                    "The startup executable reference could not be parsed. Verify the entry locally.",
                    kind=FindingKind.CONTROL_CHECK)] if "[unparsed]" in (
        record.observation.evidence.get("Executable") or ""
    ) or "[unparsed]" in (record.observation.evidence.get("Executables") or "") else []


def task_action_error(evidence):
    total, unsupported, unavailable = (evidence[key] for key in
                                       ("ActionCount", "UnsupportedActionCount", "UnavailableActionCount"))
    if (any(type(count) is not int or count < 0 for count in (total, unsupported, unavailable))
            or not total or unavailable or unsupported > total):
        return "task_action_details_unavailable"
    if unsupported:
        return "unsupported_task_action"
    if not evidence["Executables"]:
        return "task_action_details_unavailable"
    return None


def scanners():
    return [
        InventoryScanner("windows.persistence.registry", "Run, RunOnce and Explorer Run registry keys",
                         RUN, ("Location", "Name", "Executable"), ("Location", "Name"), review,
                         required=(("Location", str), ("Executable", str))),
        InventoryScanner("windows.persistence.folders", "Current-user and common Startup folders",
                         FOLDERS, ("Scope", "Name", "Extension", "Modified", "CollectionError"),
                         ("Scope", "Name"), version="4", required=(("Scope", str), ("Name", str))),
        InventoryScanner("windows.persistence.tasks", "Get-ScheduledTask", TASKS,
                         ("Path", "Name", "State", "Enabled", "Executables", "Registered", "ActionCount",
                          "UnsupportedActionCount", "UnsupportedActionTypes", "UnavailableActionCount"),
                         ("Path", "Name"), review,
                         required=(("Path", str), ("Name", str), ("State", str),
                                   ("Enabled", bool), ("ActionCount", int), ("UnsupportedActionCount", int),
                                   ("UnavailableActionCount", int)), row_error=task_action_error),
        InventoryScanner("windows.persistence.services", "Win32_Service", SERVICES,
                         ("Name", "State", "StartMode", "Executable"), ("Name",), review,
                         require_rows=True, required=(("Name", str), ("State", str),
                                                      ("StartMode", str), ("Executable", str))),
    ]
