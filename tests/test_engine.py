"""Integration tests for the Argus detection engine."""

import json
from io import StringIO

from rich.console import Console

from argus.engine import DetectionEngine
from argus.rules import suspicious_office_child


def test_engine_returns_and_logs_expected_alert(tmp_path) -> None:
    alert_path = tmp_path / "alerts.jsonl"
    console_output = StringIO()
    engine = DetectionEngine(
        rules=(suspicious_office_child,),
        alert_path=alert_path,
        console=Console(file=console_output, force_terminal=False),
    )
    event = {
        "event_type": "process_create",
        "EventID": 1,
        "UtcTime": "2026-06-11T12:00:00Z",
        "Computer": "ARGUS-TEST",
        "User": r"ARGUS-TEST\analyst",
        "Image": r"C:\Windows\System32\cmd.exe",
        "CommandLine": "cmd.exe /c approved-test-command",
        "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
        "ParentCommandLine": "WINWORD.EXE test-document.docm",
        "ProcessGuid": "{00000000-0000-0000-0000-000000000002}",
        "ProcessId": 2000,
    }

    alerts = engine.process_event(event)

    assert [alert.rule_id for alert in alerts] == ["ARGUS-001"]
    assert engine.state == {"events_processed": 1, "alerts_emitted": 1}
    assert alert_path.exists()
    logged_alert = json.loads(alert_path.read_text(encoding="utf-8"))
    assert logged_alert["rule_id"] == "ARGUS-001"
    assert "Suspicious Office Child Process" in console_output.getvalue()


def test_engine_benign_event_produces_no_alert(tmp_path) -> None:
    alert_path = tmp_path / "alerts.jsonl"
    engine = DetectionEngine(
        alert_path=alert_path,
        console=Console(file=StringIO(), force_terminal=False),
    )
    event = {
        "event_type": "process_create",
        "Image": r"C:\Windows\System32\notepad.exe",
        "CommandLine": "notepad.exe",
        "ParentImage": r"C:\Windows\explorer.exe",
    }

    alerts = engine.process_event(event)

    assert alerts == []
    assert engine.state == {"events_processed": 1, "alerts_emitted": 0}
    assert not alert_path.exists()


def test_alert_dictionary_contains_professional_fields() -> None:
    event = {
        "event_type": "process_create",
        "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "CommandLine": "powershell.exe -EncodedCommand ZABlAG0AbwA=",
        "ParentImage": r"C:\Windows\explorer.exe",
    }
    engine = DetectionEngine(
        alert_path="unused-in-this-test.jsonl",
        console=Console(file=StringIO(), force_terminal=False),
    )

    alert = engine.rules[1](event, engine.state)

    assert alert is not None
    alert_dictionary = alert.to_dict()
    expected_fields = {
        "rule_id",
        "rule_name",
        "severity",
        "confidence",
        "mitre_technique",
        "mitre_tactic",
        "evidence",
        "recommended_triage",
        "false_positive_notes",
    }
    assert expected_fields <= alert_dictionary.keys()
