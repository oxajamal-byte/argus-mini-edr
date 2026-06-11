"""Detection-as-code rules for normalized Windows telemetry."""

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import PureWindowsPath
from typing import Any

from argus.alert import Alert

Event = dict[str, Any]
EngineState = dict[str, Any]
Rule = Callable[[Event, EngineState], Alert | None]


def _timestamp(event: Event) -> str:
    return str(event.get("timestamp") or datetime.now(timezone.utc).isoformat())


def _windows_name(path: Any) -> str:
    return PureWindowsPath(str(path or "")).name.lower()


def suspicious_office_child(event: Event, state: EngineState) -> Alert | None:
    """Detect Office applications spawning commonly abused script interpreters."""

    office_parents = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
    suspicious_children = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}
    parent = _windows_name(event.get("parent_image"))
    child = _windows_name(event.get("image"))

    if event.get("event_type") != "process_create" or parent not in office_parents:
        return None
    if child not in suspicious_children:
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-001",
        rule_name="Suspicious Office Child Process",
        severity="high",
        mitre_technique="T1204.002 / T1059",
        description=f"{parent} spawned suspicious interpreter {child}.",
        evidence={"parent_image": event.get("parent_image"), "image": event.get("image"), "command_line": event.get("command_line", "")},
        action_taken="alert_only",
    )


def encoded_powershell(event: Event, state: EngineState) -> Alert | None:
    """Detect PowerShell launched with an encoded-command switch."""

    image = _windows_name(event.get("image"))
    command_line = str(event.get("command_line", "")).lower()
    encoded_switches = (" -enc ", " -encodedcommand ", " /enc ", " /encodedcommand ")

    padded_command = f" {command_line} "
    if event.get("event_type") != "process_create" or image not in {"powershell.exe", "pwsh.exe"}:
        return None
    if not any(switch in padded_command for switch in encoded_switches):
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-002",
        rule_name="Encoded PowerShell Command",
        severity="high",
        mitre_technique="T1059.001",
        description="PowerShell was launched with an encoded-command switch.",
        evidence={"image": event.get("image"), "command_line": event.get("command_line", "")},
        action_taken="alert_only",
    )


def lsass_access_placeholder(event: Event, state: EngineState) -> Alert | None:
    """Placeholder detection for process-access telemetry targeting LSASS."""

    if event.get("event_type") != "process_access":
        return None
    if _windows_name(event.get("target_image")) != "lsass.exe":
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-003",
        rule_name="LSASS Process Access",
        severity="critical",
        mitre_technique="T1003.001",
        description="A process-access event targeted LSASS; validate the source process and access rights.",
        evidence={"source_image": event.get("source_image"), "target_image": event.get("target_image"), "granted_access": event.get("granted_access", "")},
        action_taken="alert_only",
    )


def ransomware_burst_placeholder(event: Event, state: EngineState) -> Alert | None:
    """Placeholder detection for a high-volume file modification event."""

    threshold = int(state.get("ransomware_burst_threshold", 20))
    count = int(event.get("file_modification_count", 0))
    if event.get("event_type") != "file_modification_burst" or count < threshold:
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-004",
        rule_name="Ransomware-like File Modification Burst",
        severity="critical",
        mitre_technique="T1486",
        description=f"Observed {count} file modifications in a telemetry-defined burst.",
        evidence={"image": event.get("image"), "file_modification_count": count, "scope": event.get("scope", "")},
        action_taken="alert_only",
    )


DEFAULT_RULES: tuple[Rule, ...] = (
    suspicious_office_child,
    encoded_powershell,
    lsass_access_placeholder,
    ransomware_burst_placeholder,
)
