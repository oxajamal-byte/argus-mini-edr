"""Structured alerts emitted by Argus detection rules."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class Alert:
    """A single behavioral detection result."""

    timestamp: str
    rule_id: str
    rule_name: str
    severity: str
    confidence: str
    mitre_technique: str
    mitre_tactic: str
    description: str
    why_it_matters: str
    evidence: dict[str, Any]
    recommended_triage: list[str]
    false_positive_notes: str
    action_taken: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation of the alert."""

        return asdict(self)
