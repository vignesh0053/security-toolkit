"""Local TOML configuration and deterministic assessment policy."""

from dataclasses import dataclass, field
from pathlib import Path
import re
import tomllib


@dataclass(frozen=True)
class Policy:
    version: str = "windows-v1"
    signature_max_days: int = 7
    require_firewall: bool = True
    require_uac: bool = True
    require_system_bitlocker: bool = False
    approved_remote_access: tuple[str, ...] = ()


@dataclass(frozen=True)
class Branding:
    client: str = ""
    organization: str = ""
    title: str = "Endpoint security assessment"
    accent: str = "#214761"
    include_evidence: bool = True


@dataclass(frozen=True)
class Configuration:
    policy: Policy = field(default_factory=Policy)
    report: Branding = field(default_factory=Branding)


def load_configuration(path: Path | None) -> Configuration:
    if path is None:
        return Configuration()
    with path.open("rb") as source:
        data = tomllib.load(source)
    if data.keys() - {"policy", "report"} or any(not isinstance(section, dict) for section in data.values()):
        raise ValueError("Expected policy and report configuration tables")
    settings = dict(data.get("policy", {}))
    if "approved_remote_access" in settings:
        services = settings["approved_remote_access"]
        if not isinstance(services, list) or any(
            service not in ("rdp", "sshd", "winrm") for service in services
        ):
            raise ValueError("Invalid approved remote access list")
        settings["approved_remote_access"] = tuple(services)
    policy = Policy(**settings)
    report = Branding(**data.get("report", {}))
    if (
        not isinstance(policy.version, str) or not policy.version.strip()
        or type(policy.signature_max_days) is not int or policy.signature_max_days < 0
        or any(type(value) is not bool for value in (
            policy.require_firewall, policy.require_uac, policy.require_system_bitlocker,
            report.include_evidence,
        ))
        or any(not isinstance(value, str) for value in (
            report.client, report.organization, report.title, report.accent,
        ))
        or not report.title.strip()
        or not re.fullmatch(r"#[0-9a-fA-F]{6}", report.accent)
    ):
        raise ValueError("Invalid policy or reporting preference")
    return Configuration(policy, report)
