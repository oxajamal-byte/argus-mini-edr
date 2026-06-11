"""Tests for the read-only Sysmon Windows Event Log collector."""

from io import StringIO
from types import SimpleNamespace
from unittest.mock import Mock

from rich.console import Console

from argus import cli, collector

SYSMON_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <Computer>ARGUS-TEST</Computer>
  </System>
  <EventData>
    <Data Name="Image">C:\Windows\System32\notepad.exe</Data>
    <Data Name="CommandLine">notepad.exe</Data>
    <Data Name="ParentImage">C:\Windows\explorer.exe</Data>
  </EventData>
</Event>
"""


def fake_win32evtlog() -> SimpleNamespace:
    return SimpleNamespace(
        EvtQueryChannelPath=1,
        EvtQueryReverseDirection=2,
        EvtRenderEventXml=1,
        EvtQuery=Mock(return_value="query-handle"),
        EvtNext=Mock(side_effect=[["event-handle"], []]),
        EvtRender=Mock(return_value=SYSMON_XML),
        EvtClose=Mock(),
    )


def test_collector_handles_missing_sysmon_channel_gracefully(monkeypatch) -> None:
    event_log = fake_win32evtlog()
    event_log.EvtQuery.side_effect = OSError("channel not found")
    monkeypatch.setattr(collector, "win32evtlog", event_log)

    assert collector.check_sysmon_channel() is False
    assert collector.read_recent_sysmon_events() == []
    assert "Sysmon" in collector.get_collector_status()


def test_collector_returns_parsed_events_from_mocked_xml(monkeypatch) -> None:
    event_log = fake_win32evtlog()
    monkeypatch.setattr(collector, "win32evtlog", event_log)

    events = collector.read_recent_sysmon_events(max_events=1)

    assert events == [
        {
            "EventID": 1,
            "Computer": "ARGUS-TEST",
            "Image": r"C:\Windows\System32\notepad.exe",
            "CommandLine": "notepad.exe",
            "ParentImage": r"C:\Windows\explorer.exe",
            "event_type": "process_create",
        }
    ]
    event_log.EvtRender.assert_called_once_with("event-handle", event_log.EvtRenderEventXml)
    assert event_log.EvtClose.call_count == 2


def test_collector_treats_no_more_items_as_normal_completion(monkeypatch) -> None:
    event_log = fake_win32evtlog()
    event_log.EvtNext.side_effect = OSError(259, "no more items")
    monkeypatch.setattr(collector, "win32evtlog", event_log)

    assert collector.read_recent_sysmon_events() == []
    assert collector.get_collector_status() == "Read 0 recent Sysmon event(s)."


def test_collector_supports_pywin32_without_evtclose(monkeypatch) -> None:
    event_log = fake_win32evtlog()
    delattr(event_log, "EvtClose")
    monkeypatch.setattr(collector, "win32evtlog", event_log)

    assert collector.check_sysmon_channel() is True
    assert collector.read_recent_sysmon_events(max_events=1)[0]["EventID"] == 1


def test_collect_demo_does_not_require_real_sysmon(monkeypatch, tmp_path) -> None:
    output = StringIO()
    console = Console(file=output, force_terminal=False)
    engine = cli.DetectionEngine(alert_path=tmp_path / "alerts.jsonl", console=console)
    monkeypatch.setattr(collector, "check_sysmon_channel", lambda: True)
    monkeypatch.setattr(
        collector,
        "read_recent_sysmon_events",
        lambda max_events: [
            {
                "EventID": 1,
                "event_type": "process_create",
                "Image": r"C:\Windows\System32\notepad.exe",
            }
        ],
    )

    cli.run_collect_demo(console=console, engine=engine)

    assert "Collected 1 events, emitted 0 alerts." in output.getvalue()
    assert not (tmp_path / "alerts.jsonl").exists()


def test_collect_demo_alerts_only_processes_all_events(monkeypatch, tmp_path) -> None:
    output = StringIO()
    console = Console(file=output, force_terminal=False)
    engine = cli.DetectionEngine(alert_path=tmp_path / "alerts.jsonl", console=console)
    requested_counts = []
    events = [
        {
            "EventID": 1,
            "event_type": "process_create",
            "Image": r"C:\Windows\System32\notepad.exe",
            "CommandLine": "notepad.exe",
            "ParentImage": r"C:\Windows\explorer.exe",
        },
        {
            "EventID": 1,
            "event_type": "process_create",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -EncodedCommand ZABlAG0AbwA=",
            "ParentImage": r"C:\Windows\explorer.exe",
        },
    ]
    monkeypatch.setattr(collector, "check_sysmon_channel", lambda: True)
    monkeypatch.setattr(
        collector,
        "read_recent_sysmon_events",
        lambda max_events: requested_counts.append(max_events) or events,
    )

    cli.run_collect_demo(
        console=console,
        engine=engine,
        max_events=30,
        alerts_only=True,
    )

    rendered_output = output.getvalue()
    assert requested_counts == [30]
    assert engine.state == {"events_processed": 2, "alerts_emitted": 1}
    assert "ARGUS-002" in rendered_output
    assert "'EventID': 1" not in rendered_output
    assert "Collected 2 events, emitted 1 alerts." in rendered_output


def test_collect_demo_cli_options_parse_without_sysmon() -> None:
    args = cli.build_parser().parse_args(
        ["collect-demo", "--max-events", "30", "--alerts-only"]
    )
    show_args = cli.build_parser().parse_args(["collect-demo", "--show-events"])

    assert args.mode == "collect-demo"
    assert args.max_events == 30
    assert args.alerts_only is True
    assert args.show_events is False
    assert show_args.max_events == 10
    assert show_args.alerts_only is False
    assert show_args.show_events is True
