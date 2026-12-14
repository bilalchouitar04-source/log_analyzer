"""Canonical data models shared by parsers, detectors, storage, reports and GUI."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable

SEVERITY_ORDER: dict[str, int] = {
    "DEBUG": 10,
    "INFO": 20,
    "NOTICE": 25,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}


def severity_rank(value: str) -> int:
    """Return a comparable numeric rank for a textual severity."""
    return SEVERITY_ORDER.get(str(value).upper(), 20)


def max_severity(values: Iterable[str], default: str = "INFO") -> str:
    """Return the highest severity from an iterable of severity names."""
    items = [str(value).upper() for value in values]
    if not items:
        return default
    return max(items, key=severity_rank)


@dataclass(slots=True)
class Event:
    """One normalized log event."""

    timestamp: datetime
    source: str
    format: str
    raw: str
    message: str
    event_template: str
    severity: str = "INFO"
    fields: dict[str, Any] = field(default_factory=dict)
    line_number: int = 0
    offset: int = 0
    id: int | None = None


@dataclass(slots=True)
class Alert:
    """A detection result tied to the event that triggered it."""

    rule_id: str
    name: str
    severity: str
    event: Event
    entity: str = "unknown"
    description: str = ""
    score: float = 1.0
    tags: list[str] = field(default_factory=list)
    timestamp: datetime | None = None

    def __post_init__(self) -> None:
        if self.timestamp is None:
            self.timestamp = self.event.timestamp


@dataclass(slots=True)
class Incident:
    """A cluster of related alerts and their supporting events."""

    title: str
    severity: str
    alerts: list[Alert]
    first_seen: datetime
    last_seen: datetime
    entities: list[str]
    events: list[Event] = field(default_factory=list)
    summary: str = ""
    score: float = 0.0
    status: str = "open"
    id: int | None = None

    def add_alert(self, alert: Alert) -> None:
        """Attach an alert and expand the incident time/entity envelope."""
        self.alerts.append(alert)
        if alert.event not in self.events:
            self.events.append(alert.event)
        if alert.timestamp < self.first_seen:
            self.first_seen = alert.timestamp
        if alert.timestamp > self.last_seen:
            self.last_seen = alert.timestamp
        if alert.entity not in self.entities:
            self.entities.append(alert.entity)
        self.severity = max_severity([self.severity, alert.severity])
        self.score = round(self.score + alert.score, 2)
