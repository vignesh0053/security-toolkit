"""Run internal, fixed local Windows PowerShell queries."""

import base64
import ctypes
from io import BytesIO
import json
from pathlib import Path
from queue import Empty, Queue
import subprocess
from threading import Thread
from time import monotonic

from ...core.models import CollectionStatus

STDOUT_LIMIT = 16_000_000
STDERR_LIMIT = 64_000

DIAGNOSTICS = {
    "unavailable": (CollectionStatus.UNAVAILABLE, "Windows source unavailable or access denied."),
    "unsupported": (CollectionStatus.UNSUPPORTED, "Windows provider or command unsupported."),
    "error": (CollectionStatus.ERROR, "Windows provider query failed."),
    "timeout": (CollectionStatus.ERROR, "PowerShell collection timed out."),
    "stdout_limit": (CollectionStatus.ERROR, "PowerShell stdout exceeded the collection limit."),
    "stderr_limit": (CollectionStatus.ERROR, "PowerShell stderr exceeded the collection limit."),
    "stderr": (CollectionStatus.ERROR, "PowerShell wrote unexpected diagnostic output."),
    "pipe_error": (CollectionStatus.ERROR, "PowerShell output could not be read."),
    "malformed": (CollectionStatus.ERROR, "PowerShell returned a malformed collection frame."),
    "terminated": (CollectionStatus.ERROR, "PowerShell terminated unexpectedly."),
    "missing_status": (CollectionStatus.ERROR, "PowerShell completion status was missing."),
}


class CollectionInterrupted(Exception):
    def __init__(self, rows, reason):
        self.rows = rows
        self.reason = reason
        self.status, self.limitation = DIAGNOSTICS[reason]
        super().__init__(self.limitation)


def _system_directory():
    # Resolve the system executable without consulting PATH or the working directory.
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    directory = ctypes.create_unicode_buffer(32768)
    length = kernel.GetWindowsDirectoryW(directory, len(directory))
    if not 0 < length < len(directory):
        raise ctypes.WinError(ctypes.get_last_error())
    windows = Path(directory.value)
    native = windows / "Sysnative"
    return native if native.is_dir() else windows / "System32"


def _read_pipe(pipe, buffer, limit, limit_reason, events):
    reason = None
    try:
        with pipe:
            while chunk := pipe.read(min(65536, limit - len(buffer) + 1)):
                remaining = limit - len(buffer)
                buffer.extend(chunk[:remaining])
                if len(chunk) > remaining:
                    reason = limit_reason
                    break
    except (OSError, ValueError):
        reason = "pipe_error"
    finally:
        events.put(reason)


def _capture(arguments, cwd, timeout):
    deadline = monotonic() + timeout
    process = subprocess.Popen(
        arguments, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, bufsize=0, shell=False,
    )
    stdout, stderr = bytearray(), bytearray()
    events = Queue()
    readers = [
        Thread(target=_read_pipe, args=(pipe, buffer, limit, reason, events), daemon=True)
        for pipe, buffer, limit, reason in (
            (process.stdout, stdout, STDOUT_LIMIT, "stdout_limit"),
            (process.stderr, stderr, STDERR_LIMIT, "stderr_limit"),
        )
    ]
    started = []
    reason = None
    try:
        for reader in readers:
            reader.start()
            started.append(reader)
        for _ in readers:
            reason = events.get(timeout=max(0, deadline - monotonic()))
            if reason:
                break
        if not reason:
            process.wait(timeout=max(0, deadline - monotonic()))
    except (Empty, subprocess.TimeoutExpired):
        reason = "timeout"
    finally:
        if process.poll() is None:
            process.kill()
        returncode = process.wait()
        # Drain trailing bytes from the owned child. An inherited pipe may stay open.
        for reader, pipe in zip(readers, (process.stdout, process.stderr)):
            if reader not in started:
                pipe.close()
                continue
            reader.join(timeout=0.25)
    return bytes(stdout), returncode, reason or ("stderr" if stderr else None)


def _parse_frames(stdout, returncode, transport_error):
    rows = []
    status = None
    malformed = False
    with BytesIO(stdout) as stream:
        for line in stream:
            if not line.endswith(b"\n"):
                malformed = True
                break
            try:
                frame = json.loads(line.decode("utf-8"))
            except (ValueError, RecursionError):
                malformed = True
                break
            if status is not None or not isinstance(frame, dict):
                malformed = True
                break
            if frame.keys() == {"Row"} and isinstance(frame["Row"], dict):
                rows.append(frame["Row"])
            elif (frame.keys() == {"Status"}
                  and frame["Status"] in ("complete", "unavailable", "unsupported", "error")):
                status = frame["Status"]
            else:
                malformed = True
                break
    reason = transport_error
    if returncode and reason in (None, "stderr"):
        reason = "terminated"
    if reason == "stderr" and not malformed and status in ("unavailable", "unsupported", "error"):
        reason = status
    if reason is None:
        if malformed:
            reason = "malformed"
        elif status != "complete":
            reason = status or "missing_status"
    if reason:
        raise CollectionInterrupted(rows, reason)
    return rows


def collect(query: str, *, timeout: int = 45) -> list[dict]:
    """Run a query defined in an internal scanner, without interpolating collected values."""
    system = _system_directory()
    executable = system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    script = """
$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'All'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path $PSHOME 'Modules'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function Write-CollectionFrame($frame) {
    [Console]::WriteLine((ConvertTo-Json -InputObject $frame -Depth 5 -Compress))
}
try {
    & {
""" + query + """
    } | ForEach-Object { Write-CollectionFrame @{Row=$_} }
    Write-CollectionFrame @{Status='complete'}
} catch {
    $category = [string]$_.CategoryInfo.Category
    $id = [string]$_.FullyQualifiedErrorId
    $status = if ($_.Exception -is [System.Management.Automation.CommandNotFoundException] -or
        $id -match '^HRESULT 0x800410(0e|10)(,|$)') { 'unsupported' }
    elseif ($category -in @('PermissionDenied','SecurityError','ResourceUnavailable') -or
        $id -match '^HRESULT 0x800(70005|41003)(,|$)') { 'unavailable' }
    else { 'error' }
    Write-CollectionFrame @{Status=$status}
}
"""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return _parse_frames(*_capture(
        [str(executable), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        system, timeout,
    ))
