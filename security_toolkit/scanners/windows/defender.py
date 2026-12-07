"""Read-only Windows checks."""

import ctypes
from ctypes import wintypes

from ...core.engine import utc_timestamp
from ...core.models import Finding, FindingKind, FindingStatus, Observation


SERVICE_NAME = "WinDefend"
CHECK_ID = "windows.defender.service_status"
SOURCE = "Windows Service Control Manager"
LIMITATIONS = (
    "Coverage is limited to the local Microsoft Defender Antivirus service state.",
    "The assessment does not evaluate protection settings, signature freshness, "
    "client policy compliance, or whether malware is present.",
)


SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_STATUS = 0x0004
ERROR_SERVICE_DOES_NOT_EXIST = 1060
SERVICE_STATES = {
    1: "stopped",
    2: "start_pending",
    3: "stop_pending",
    4: "running",
    5: "continue_pending",
    6: "pause_pending",
    7: "paused",
}


class _ServiceStatus(ctypes.Structure):
    _fields_ = [
        ("service_type", wintypes.DWORD),
        ("current_state", wintypes.DWORD),
        ("controls_accepted", wintypes.DWORD),
        ("win32_exit_code", wintypes.DWORD),
        ("service_specific_exit_code", wintypes.DWORD),
        ("checkpoint", wintypes.DWORD),
        ("wait_hint", wintypes.DWORD),
    ]


def _query_service_state(service_name: str) -> int | None:
    # Load lazily so the scanner can be imported and mocked on other platforms.
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenSCManagerW.restype = wintypes.HANDLE
    api.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    api.OpenServiceW.restype = wintypes.HANDLE
    api.QueryServiceStatus.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ServiceStatus)]
    api.QueryServiceStatus.restype = wintypes.BOOL
    api.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    api.CloseServiceHandle.restype = wintypes.BOOL

    manager = api.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not manager:
        raise ctypes.WinError()
    try:
        service = api.OpenServiceW(manager, service_name, SERVICE_QUERY_STATUS)
        if not service:
            error_code = ctypes.get_last_error()
            if error_code == ERROR_SERVICE_DOES_NOT_EXIST:
                return None
            raise ctypes.WinError(error_code)
        try:
            status = _ServiceStatus()
            if not api.QueryServiceStatus(service, ctypes.byref(status)):
                raise ctypes.WinError()
            return status.current_state
        finally:
            api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)


def collect_service_status() -> Observation:
    state = _query_service_state(SERVICE_NAME)
    observed_state = "absent" if state is None else SERVICE_STATES.get(state, "unrecognized")
    evidence: dict[str, str | int] = {"service": SERVICE_NAME}
    if state is not None:
        evidence["state_code"] = state
    return Observation(SOURCE, utc_timestamp(), observed_state, evidence)


def assess_service_status(observation: Observation) -> Finding:
    state = observation.observed_state
    if state == "running":
        status = FindingStatus.PASS
    elif state in {"absent", "stopped", "paused"}:
        status = FindingStatus.FAIL
    else:
        status = FindingStatus.UNKNOWN

    summary = f"Microsoft Defender Antivirus service state is {state.replace('_', ' ')}."
    return Finding(
        CHECK_ID, "windows", status, FindingKind.CONTROL_CHECK, summary, observation,
        limitation="Service state alone cannot establish effective antivirus protection.",
    )


class DefenderScanner:
    """Collect and assess the local Microsoft Defender Antivirus service state."""

    scanner_id = CHECK_ID

    def scan(self) -> list[Finding]:
        return [assess_service_status(collect_service_status())]
