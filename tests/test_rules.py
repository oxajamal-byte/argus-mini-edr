"""Unit tests for Argus detection-as-code rules."""

import pytest

from argus.rules import (
    encoded_powershell,
    lsass_access_placeholder,
    ransomware_burst_placeholder,
    suspicious_office_child,
)


def process_event(**overrides: object) -> dict[str, object]:
    event: dict[str, object] = {
        "event_type": "process_create",
        "EventID": 1,
        "UtcTime": "2026-06-11T12:00:00Z",
        "Computer": "ARGUS-TEST",
        "User": r"ARGUS-TEST\analyst",
        "Image": r"C:\Windows\System32\notepad.exe",
        "CommandLine": "notepad.exe",
        "ParentImage": r"C:\Windows\explorer.exe",
        "ParentCommandLine": r"C:\Windows\explorer.exe",
        "ProcessGuid": "{00000000-0000-0000-0000-000000000001}",
        "ProcessId": 1000,
    }
    event.update(overrides)
    return event


def file_create_event(index: int, **overrides: object) -> dict[str, object]:
    event = process_event(
        event_type="file_create",
        EventID=11,
        UtcTime=f"2026-06-11T12:00:{index:02d}Z",
        Image=r"C:\Python311\python.exe",
        ProcessGuid="{00000000-0000-0000-0000-000000000004}",
        ProcessId=4000,
        TargetFilename=(
            r"C:\Users\Owner\Documents\Projects\argus-mini-edr\data\sandbox"
            rf"\dummy-{index:04d}.txt"
        ),
    )
    event.update(overrides)
    return event


@pytest.mark.parametrize("child", ("powershell.exe", "cmd.exe", "wscript.exe", "mshta.exe"))
def test_office_parent_spawning_suspicious_child_triggers_argus_001(child: str) -> None:
    event = process_event(
        Image=rf"C:\Windows\System32\{child}",
        CommandLine=child,
        ParentImage=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
    )

    alert = suspicious_office_child(event, {})

    assert alert is not None
    assert alert.rule_id == "ARGUS-001"


def test_normal_notepad_process_does_not_trigger_argus_001() -> None:
    assert suspicious_office_child(process_event(), {}) is None


def test_encoded_powershell_triggers_argus_002() -> None:
    event = process_event(
        Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        CommandLine="powershell.exe -NoProfile -EncodedCommand ZABlAG0AbwA=",
    )

    alert = encoded_powershell(event, {})

    assert alert is not None
    assert alert.rule_id == "ARGUS-002"


def test_normal_powershell_does_not_trigger_argus_002() -> None:
    event = process_event(
        Image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        CommandLine="powershell.exe -NoProfile -File approved-script.ps1",
    )

    assert encoded_powershell(event, {}) is None


def test_process_access_targeting_lsass_triggers_argus_003() -> None:
    event = process_event(
        event_type="process_access",
        EventID=10,
        Image=r"C:\Program Files\ArgusTest\diagnostic.exe",
        TargetImage=r"C:\Windows\System32\lsass.exe",
        GrantedAccess="0x1010",
    )

    alert = lsass_access_placeholder(event, {})

    assert alert is not None
    assert alert.rule_id == "ARGUS-003"


def test_process_access_targeting_normal_process_does_not_trigger_argus_003() -> None:
    event = process_event(
        event_type="process_access",
        EventID=10,
        TargetImage=r"C:\Windows\System32\notepad.exe",
        GrantedAccess="0x1010",
    )

    assert lsass_access_placeholder(event, {}) is None


def test_file_burst_above_threshold_triggers_argus_004() -> None:
    event = process_event(
        event_type="file_modification_burst",
        file_modification_count=21,
        time_window_seconds=10,
        scope=r"data\sandbox",
    )

    alert = ransomware_burst_placeholder(event, {"ransomware_burst_threshold": 20})

    assert alert is not None
    assert alert.rule_id == "ARGUS-004"


def test_file_burst_below_threshold_does_not_trigger_argus_004() -> None:
    event = process_event(
        event_type="file_modification_burst",
        file_modification_count=19,
        time_window_seconds=10,
        scope=r"data\sandbox",
    )

    assert ransomware_burst_placeholder(event, {"ransomware_burst_threshold": 20}) is None


def test_file_create_burst_inside_sandbox_triggers_argus_004() -> None:
    state = {"ransomware_burst_threshold": 3, "ransomware_burst_window_seconds": 10}

    alerts = [
        ransomware_burst_placeholder(file_create_event(index), state)
        for index in range(3)
    ]

    alert = alerts[-1]
    assert alert is not None
    assert alert.rule_id == "ARGUS-004"
    assert alert.evidence["count"] == 3
    assert alert.evidence["window_seconds"] == 10
    assert "dummy-0002.txt" in alert.evidence["example_target_filename"]


def test_file_create_burst_triggers_when_events_arrive_newest_first() -> None:
    state = {"ransomware_burst_threshold": 3, "ransomware_burst_window_seconds": 10}

    alerts = [
        ransomware_burst_placeholder(file_create_event(index), state)
        for index in (2, 1, 0)
    ]

    assert alerts[-1] is not None
    assert alerts[-1].rule_id == "ARGUS-004"


def test_file_create_events_outside_sandbox_do_not_trigger_argus_004() -> None:
    state = {"ransomware_burst_threshold": 2}

    alerts = [
        ransomware_burst_placeholder(
            file_create_event(
                index,
                TargetFilename=rf"C:\Users\Owner\Documents\outside-{index}.txt",
            ),
            state,
        )
        for index in range(3)
    ]

    assert alerts == [None, None, None]
    assert "ransomware_burst_histories" not in state


def test_file_create_events_below_threshold_do_not_trigger_argus_004() -> None:
    state = {"ransomware_burst_threshold": 4, "ransomware_burst_window_seconds": 10}

    alerts = [
        ransomware_burst_placeholder(file_create_event(index), state)
        for index in range(3)
    ]

    assert alerts == [None, None, None]
