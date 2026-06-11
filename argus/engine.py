"""Core detection engine."""

import json
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterable

from rich.console import Console
from rich.panel import Panel

from argus.alert import Alert
from argus.rules import DEFAULT_RULES, Rule


class DetectionEngine:
    """Run normalized events through detection rules and emit alerts."""

    def __init__(
        self,
        rules: Iterable[Rule] = DEFAULT_RULES,
        alert_path: Path | str = Path("alerts") / "alerts.jsonl",
        console: Console | None = None,
    ) -> None:
        self.rules = tuple(rules)
        self.alert_path = Path(alert_path)
        self.console = console or Console()
        self.state: dict[str, Any] = {"events_processed": 0, "alerts_emitted": 0}

    def process_event(self, event: dict[str, Any]) -> list[Alert]:
        """Run one event through every rule."""

        self.state["events_processed"] += 1
        alerts: list[Alert] = []

        for rule in self.rules:
            alert = rule(event, self.state)
            if alert is not None:
                self.emit_alert(alert)
                alerts.append(alert)

        return alerts

    def emit_alert(self, alert: Alert) -> None:
        """Print an alert and append it to the JSONL alert log."""

        self.state["alerts_emitted"] += 1
        self.console.print(
            Panel.fit(
                f"[bold]{alert.rule_name}[/bold]\n"
                f"Severity: {alert.severity}\n"
                f"MITRE ATT&CK: {alert.mitre_technique}\n"
                f"{alert.description}",
                title=alert.rule_id,
                border_style="red",
            )
        )

        self.alert_path.parent.mkdir(parents=True, exist_ok=True)
        with self.alert_path.open("a", encoding="utf-8") as alert_file:
            alert_file.write(json.dumps(asdict(alert), sort_keys=True) + "\n")
