"""Command-line interface for Argus Mini EDR."""

import argparse
from datetime import datetime, timezone
from typing import Any

from argus.engine import DetectionEngine


def _demo_events() -> list[dict[str, Any]]:
    timestamp = datetime.now(timezone.utc).isoformat()
    return [
        {
            "timestamp": timestamp,
            "event_type": "process_create",
            "parent_image": r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
            "image": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            "command_line": "powershell.exe -EncodedCommand ZABlAG0AbwA=",
        },
        {
            "timestamp": timestamp,
            "event_type": "process_access",
            "source_image": r"C:\Tools\diagnostic.exe",
            "target_image": r"C:\Windows\System32\lsass.exe",
            "granted_access": "0x1010",
        },
        {
            "timestamp": timestamp,
            "event_type": "file_modification_burst",
            "image": r"C:\ArgusDemo\safe_fixture.exe",
            "file_modification_count": 25,
            "scope": r"data\sandbox",
        },
        {
            "timestamp": timestamp,
            "event_type": "process_create",
            "parent_image": r"C:\Windows\explorer.exe",
            "image": r"C:\Windows\System32\notepad.exe",
            "command_line": "notepad.exe demo.txt",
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
