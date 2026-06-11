"""Core detection engine."""

import json
from pathlib import Path
from typing import Any, Iterable

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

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
        details = Table.grid(padding=(0, 1))
        details.add_column(style="bold", width=22)
        details.add_column()
        details.add_row("Severity / Confidence", f"{alert.severity.upper()} / {alert.confidence.upper()}")
        details.add_row("MITRE ATT&CK", f"{alert.mitre_technique} | {alert.mitre_tactic}")
        details.add_row("Description", alert.description)
        details.add_row("Why it matters", alert.why_it_matters)
        details.add_row("Key evidence", self._format_evidence(alert.evidence))
        details.add_row("Recommended triage", "\n".join(f"{index}. {step}" for index, step in enumerate(alert.recommended_triage, 1)))
        details.add_row("False-positive notes", alert.false_positive_notes)
        details.add_row("Action taken", alert.action_taken)
        self.console.print(
            Panel(
                details,
                title=f"{alert.rule_id} | {alert.rule_name}",
                border_style="blue",
                expand=False,
            )
        )

        self.alert_path.parent.mkdir(parents=True, exist_ok=True)
        with self.alert_path.open("a", encoding="utf-8") as alert_file:
            alert_file.write(json.dumps(alert.to_dict(), sort_keys=True) + "\n")

    @staticmethod
    def _format_evidence(evidence: dict[str, Any]) -> Text:
        text = Text()
        for index, (key, value) in enumerate(evidence.items()):
            if index:
                text.append("\n")
            text.append(f"{key}: ", style="bold")
            text.append(str(value))
        return text
