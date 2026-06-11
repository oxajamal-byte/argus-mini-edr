"""Command-line interface for Argus Mini EDR."""

import argparse
from datetime import datetime, timezone
from typing import Any

from rich.console import Console
from rich.pretty import Pretty

from argus import collector
from argus.engine import DetectionEngine
from argus.event_parser import parse_sysmon_xml

PARSE_DEMO_XML = r"""
<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <System>
    <EventID>1</EventID>
    <Computer>ARGUS-LAB01</Computer>
  </System>
  <EventData>
    <Data Name="UtcTime">2026-06-11 12:00:00.000</Data>
    <Data Name="ProcessGuid">{55555555-5555-5555-5555-555555555555}</Data>
    <Data Name="ProcessId">4120</Data>
    <Data Name="Image">C:\Windows\System32\notepad.exe</Data>
    <Data Name="CommandLine">notepad.exe C:\ArgusDemo\demo.txt</Data>
    <Data Name="User">ARGUS-LAB\analyst</Data>
    <Data Name="ParentImage">C:\Windows\explorer.exe</Data>
    <Data Name="ParentCommandLine">C:\Windows\Explorer.EXE</Data>
  </EventData>
</Event>
"""


def _demo_events() -> list[dict[str, Any]]:
    timestamp = datetime.now(timezone.utc).isoformat()
    return [
        {
            "event_type": "process_create",
            "EventID": 1,
            "UtcTime": timestamp,
            "Computer": "ARGUS-LAB01",
            "User": r"ARGUS-LAB\analyst",
            "Image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "CommandLine": "powershell.exe -NoProfile -EncodedCommand ZABlAG0AbwA=",
            "ParentImage": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "ParentCommandLine": r'"WINWORD.EXE" "C:\ArgusDemo\quarterly-review.docm"',
            "ProcessGuid": "{11111111-1111-1111-1111-111111111111}",
            "ProcessId": 4120,
        },
        {
            "event_type": "process_access",
            "EventID": 10,
            "UtcTime": timestamp,
            "Computer": "ARGUS-LAB01",
            "User": "NT AUTHORITY\\SYSTEM",
            "Image": r"C:\Program Files\ArgusDemo\diagnostic.exe",
            "CommandLine": r'"C:\Program Files\ArgusDemo\diagnostic.exe" --inspect-process',
            "ParentImage": r"C:\Windows\System32\services.exe",
            "ParentCommandLine": r"C:\Windows\System32\services.exe",
            "ProcessGuid": "{22222222-2222-2222-2222-222222222222}",
            "ProcessId": 2844,
            "TargetImage": r"C:\Windows\System32\lsass.exe",
            "GrantedAccess": "0x1010",
        },
        {
            "event_type": "file_modification_burst",
            "EventID": "ARGUS-FILE-BURST",
            "UtcTime": timestamp,
            "Computer": "ARGUS-LAB01",
            "User": r"ARGUS-LAB\analyst",
            "Image": r"C:\ArgusDemo\safe_fixture.exe",
            "CommandLine": r"C:\ArgusDemo\safe_fixture.exe --scope data\sandbox",
            "ParentImage": r"C:\Windows\System32\cmd.exe",
            "ParentCommandLine": r"cmd.exe /c safe-demo-only",
            "ProcessGuid": "{33333333-3333-3333-3333-333333333333}",
            "ProcessId": 5276,
            "TargetImage": "",
            "GrantedAccess": "",
            "file_modification_count": 25,
            "time_window_seconds": 10,
            "scope": r"data\sandbox",
        },
        {
            "event_type": "process_create",
            "EventID": 1,
            "UtcTime": timestamp,
            "Computer": "ARGUS-LAB01",
            "User": r"ARGUS-LAB\analyst",
            "Image": r"C:\Windows\System32\notepad.exe",
            "CommandLine": r"notepad.exe C:\ArgusDemo\demo.txt",
            "ParentImage": r"C:\Windows\explorer.exe",
            "ParentCommandLine": r"C:\Windows\Explorer.EXE",
            "ProcessGuid": "{44444444-4444-4444-4444-444444444444}",
            "ProcessId": 6104,
            "TargetImage": "",
            "GrantedAccess": "",
            "file_modification_count": 0,
            "time_window_seconds": 0,
        },
    ]


def run_collect_demo(
    console: Console | None = None,
    engine: DetectionEngine | None = None,
) -> None:
    """Read recent Sysmon events and pass them through the detection engine."""

    console = console or Console()
    if not collector.check_sysmon_channel():
        console.print(f"[yellow]{collector.get_collector_status()}[/yellow]")
        console.print("No changes were made. The collector only reads existing events.")
        return

    events = collector.read_recent_sysmon_events()
    if not events:
        console.print(f"[yellow]{collector.get_collector_status()}[/yellow]")

    engine = engine or DetectionEngine(console=console)
    for event in events:
        console.print(Pretty(event, expand_all=True))
        engine.process_event(event)

    console.print(
        f"[bold]Collected {len(events)} events, emitted "
        f"{engine.state['alerts_emitted']} alerts.[/bold]"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Argus Mini EDR behavioral detection engine")
    parser.add_argument(
        "mode",
        choices=("demo", "parse-demo", "collect-demo"),
        help="Run a safe built-in or read-only collection demo",
    )
    args = parser.parse_args()

    if args.mode == "demo":
        engine = DetectionEngine()
        for event in _demo_events():
            engine.process_event(event)
        engine.console.print(
            f"[green]Demo complete:[/green] {engine.state['events_processed']} events processed, "
            f"{engine.state['alerts_emitted']} alerts emitted."
        )
    elif args.mode == "parse-demo":
        parsed_event = parse_sysmon_xml(PARSE_DEMO_XML)
        console = Console()
        console.print("[bold]Parsed synthetic Sysmon event:[/bold]")
        console.print(Pretty(parsed_event, expand_all=True))
    elif args.mode == "collect-demo":
        run_collect_demo()


if __name__ == "__main__":
    main()
