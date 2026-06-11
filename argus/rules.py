"""Detection-as-code rules for normalized Windows telemetry."""

from collections.abc import Callable
from datetime import datetime, timezone
import ntpath
from pathlib import PureWindowsPath
from typing import Any

from argus.alert import Alert

Event = dict[str, Any]
EngineState = dict[str, Any]
Rule = Callable[[Event, EngineState], Alert | None]
ARGUS_SANDBOX_PATH = ntpath.normcase(
    ntpath.normpath(
        r"C:\Users\Owner\Documents\Projects\argus-mini-edr\data\sandbox"
    )
)


def _timestamp(event: Event) -> str:
    return str(_field(event, "UtcTime", "timestamp") or datetime.now(timezone.utc).isoformat())


def _windows_name(path: Any) -> str:
    return PureWindowsPath(str(path or "")).name.lower()


def _field(event: Event, *names: str, default: Any = "") -> Any:
    for name in names:
        if name in event:
            return event[name]
    return default


def _common_evidence(event: Event) -> dict[str, Any]:
    fields = ("EventID", "UtcTime", "Computer", "User", "ProcessGuid", "ProcessId")
    return {field: event[field] for field in fields if field in event}


def _event_datetime(event: Event) -> datetime:
    value = str(_field(event, "UtcTime", "timestamp") or "")
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _inside_argus_sandbox(path: Any) -> bool:
    target = ntpath.normcase(ntpath.normpath(str(path or "")))
    try:
        return target != ARGUS_SANDBOX_PATH and ntpath.commonpath(
            (target, ARGUS_SANDBOX_PATH)
        ) == ARGUS_SANDBOX_PATH
    except ValueError:
        return False


def _largest_burst_in_window(history: list[datetime], window_seconds: int) -> int:
    """Return the largest timestamp group observed within the configured window."""

    start = 0
    largest_burst = 0
    for end, end_time in enumerate(history):
        while (end_time - history[start]).total_seconds() > window_seconds:
            start += 1
        largest_burst = max(largest_burst, end - start + 1)
    return largest_burst


def suspicious_office_child(event: Event, state: EngineState) -> Alert | None:
    """Detect Office applications spawning commonly abused script interpreters."""

    office_parents = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
    suspicious_children = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "mshta.exe"}
    parent_image = _field(event, "ParentImage", "parent_image")
    image = _field(event, "Image", "image")
    parent = _windows_name(parent_image)
    child = _windows_name(image)

    if event.get("event_type") != "process_create" or parent not in office_parents:
        return None
    if child not in suspicious_children:
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-001",
        rule_name="Suspicious Office Child Process",
        severity="high",
        confidence="high",
        mitre_technique="T1204.002, T1059",
        mitre_tactic="Execution",
        description=f"{parent} created {child}, an unusual Office child-process relationship.",
        why_it_matters="Office applications are frequently used as an initial execution path for script interpreters and command shells.",
        evidence={
            **_common_evidence(event),
            "Image": image,
            "CommandLine": _field(event, "CommandLine", "command_line"),
            "ParentImage": parent_image,
            "ParentCommandLine": _field(event, "ParentCommandLine", "parent_command_line"),
        },
        recommended_triage=[
            "Confirm whether the user intentionally opened a document that required automation.",
            "Review the child command line and related process tree.",
            "Check the document source and nearby endpoint alerts.",
        ],
        false_positive_notes="Legitimate Office add-ins, macros, and administrative workflows can create command shells or script interpreters.",
        action_taken="Alert logged; no automated response.",
    )


def encoded_powershell(event: Event, state: EngineState) -> Alert | None:
    """Detect PowerShell launched with an encoded-command switch."""

    image_path = _field(event, "Image", "image")
    command_line_value = _field(event, "CommandLine", "command_line")
    image = _windows_name(image_path)
    command_line = str(command_line_value).lower()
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
        confidence="medium",
        mitre_technique="T1059.001",
        mitre_tactic="Execution",
        description="PowerShell was started with an encoded-command parameter.",
        why_it_matters="Encoded commands reduce command-line visibility and are commonly reviewed during investigations for concealed script execution.",
        evidence={
            **_common_evidence(event),
            "Image": image_path,
            "CommandLine": command_line_value,
            "ParentImage": _field(event, "ParentImage", "parent_image"),
            "ParentCommandLine": _field(event, "ParentCommandLine", "parent_command_line"),
        },
        recommended_triage=[
            "Decode the command in an isolated analysis workflow without executing it.",
            "Review the parent process and initiating user.",
            "Correlate with PowerShell logging and subsequent process or network activity.",
        ],
        false_positive_notes="Software deployment tools and administrators may use encoded PowerShell for reliable argument handling.",
        action_taken="Alert logged; no automated response.",
    )


def lsass_access_placeholder(event: Event, state: EngineState) -> Alert | None:
    """Placeholder detection for process-access telemetry targeting LSASS."""

    if event.get("event_type") != "process_access":
        return None
    target_image = _field(event, "TargetImage", "target_image")
    if _windows_name(target_image) != "lsass.exe":
        return None

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-003",
        rule_name="LSASS Process Access",
        severity="critical",
        confidence="medium",
        mitre_technique="T1003.001",
        mitre_tactic="Credential Access",
        description="A process requested access to the LSASS process.",
        why_it_matters="Access to LSASS can be associated with credential dumping, but legitimate security and diagnostic software may also access it.",
        evidence={
            **_common_evidence(event),
            "Image": _field(event, "Image", "source_image", "image"),
            "TargetImage": target_image,
            "GrantedAccess": _field(event, "GrantedAccess", "granted_access"),
        },
        recommended_triage=[
            "Validate the source process path, signer, and expected function.",
            "Interpret the requested access mask and compare it with approved software.",
            "Review related process, logon, and endpoint security events.",
        ],
        false_positive_notes="Endpoint security, backup, monitoring, and diagnostic products may legitimately access LSASS.",
        action_taken="Alert logged; no automated response.",
    )


def ransomware_burst_placeholder(event: Event, state: EngineState) -> Alert | None:
    """Detect synthetic or real high-volume file activity in the Argus sandbox."""

    threshold = int(state.get("ransomware_burst_threshold", 20))
    window_seconds = int(state.get("ransomware_burst_window_seconds", 10))

    if event.get("event_type") == "file_modification_burst":
        count = int(_field(event, "file_modification_count", default=0))
        if count < threshold:
            return None
        return _ransomware_burst_alert(
            event,
            count=count,
            window_seconds=int(_field(event, "time_window_seconds", default=window_seconds)),
            target_filename="",
            scope=_field(event, "scope"),
        )

    if event.get("event_type") != "file_create" and event.get("EventID") != 11:
        return None
    target_filename = _field(event, "TargetFilename", "target_filename")
    if not _inside_argus_sandbox(target_filename):
        return None

    process_key = str(
        _field(event, "ProcessGuid", "process_guid")
        or _field(event, "Image", "image")
    ).lower()
    if not process_key:
        return None

    histories = state.setdefault("ransomware_burst_histories", {})
    history = histories.setdefault(process_key, [])
    history.append(_event_datetime(event))
    history.sort()
    count = _largest_burst_in_window(history, window_seconds)

    alerted_processes = state.setdefault("ransomware_burst_alerted_processes", set())
    if count < threshold or process_key in alerted_processes:
        return None
    alerted_processes.add(process_key)

    return _ransomware_burst_alert(
        event,
        count=count,
        window_seconds=window_seconds,
        target_filename=target_filename,
        scope=r"data\sandbox",
    )


def _ransomware_burst_alert(
    event: Event,
    *,
    count: int,
    window_seconds: int,
    target_filename: Any,
    scope: Any,
) -> Alert:
    """Build an alert for a synthetic or real file burst."""

    return Alert(
        timestamp=_timestamp(event),
        rule_id="ARGUS-004",
        rule_name="Ransomware-like File Modification Burst",
        severity="critical",
        confidence="medium",
        mitre_technique="T1486",
        mitre_tactic="Impact",
        description=f"A single process was associated with {count} file modifications in a short time window.",
        why_it_matters="A rapid burst of file changes can indicate data encryption or destructive activity and warrants prompt validation.",
        evidence={
            **_common_evidence(event),
            "Image": _field(event, "Image", "image"),
            "CommandLine": _field(event, "CommandLine", "command_line"),
            "count": count,
            "window_seconds": window_seconds,
            "example_target_filename": target_filename,
            "scope": scope,
        },
        recommended_triage=[
            "Confirm the process identity, signer, and initiating user.",
            "Review affected paths and file extensions within the reported scope.",
            "Determine whether the activity matches an approved backup, synchronization, or bulk-edit operation.",
        ],
        false_positive_notes="Backup, synchronization, indexing, build, and bulk file-management tools can produce similar bursts.",
        action_taken="Alert logged; no automated response.",
    )


DEFAULT_RULES: tuple[Rule, ...] = (
    suspicious_office_child,
    encoded_powershell,
    lsass_access_placeholder,
    ransomware_burst_placeholder,
)
