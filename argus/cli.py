"""Command-line interface for Argus Mini EDR."""

import argparse
from datetime import datetime, timezone
from typing import Any

from argus.engine import DetectionEngine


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


def main() -> None:
    parser = argparse.ArgumentParser(description="Argus Mini EDR behavioral detection engine")
    parser.add_argument("mode", choices=("demo",), help="Run a safe built-in telemetry demo")
    args = parser.parse_args()

    if args.mode == "demo":
        engine = DetectionEngine()
        for event in _demo_events():
            engine.process_event(event)
        engine.console.print(
            f"[green]Demo complete:[/green] {engine.state['events_processed']} events processed, "
            f"{engine.state['alerts_emitted']} alerts emitted."
        )


if __name__ == "__main__":
    main()
