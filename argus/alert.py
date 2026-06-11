"""Structured alerts emitted by Argus detection rules."""

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class Alert:
    """A single behavioral detection result."""

    timestamp: str
    rule_id: str
    rule_name: str
    severity: str
    mitre_technique: str
    description: str
    evidence: dict[str, Any]
    action_taken: str
