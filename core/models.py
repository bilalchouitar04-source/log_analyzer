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

    @property
    def src_ip(self) -> str:
        for key in ("src_ip", "source_ip", "ip", "remote_addr", "client_ip", "client"):
            value = self.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    @property
    def user(self) -> str:
        for key in ("user", "username", "actor", "uid"):
            value = self.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    @property
    def host(self) -> str:
        for key in ("host", "dst_host", "hostname", "server"):
            value = self.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    @property
    def ip_class(self) -> str:
        return str(self.fields.get("src_ip_class", ""))

    @property
    def network_scope(self) -> str:
        return str(self.fields.get("network_scope") or self.ip_class or "")

    @property
    def process(self) -> str:
        val = self.fields.get("process") or self.fields.get("facility") or ""
        pid = self.fields.get("pid") or ""
        return f"{val}[{pid}]" if val and pid else str(val)

    @property
    def port(self) -> str:
        for key in ("dst_port", "port", "src_port"):
            value = self.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    @property
    def action(self) -> str:
        for key in ("action", "auth_method", "event", "method"):
            value = self.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    @property
    def geo_label(self) -> str:
        parts = [str(self.fields.get("src_city", "")).strip(), str(self.fields.get("src_country", "")).strip()]
        return ", ".join(part for part in parts if part)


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
    mitre: list[str] = field(default_factory=list)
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
    notes: str = ""
    mitre: list[str] = field(default_factory=list)
    id: int | None = None

    def add_alert(self, alert: Alert) -> None:
        """Attach an alert and expand the incident time/entity envelope."""
        self.alerts.append(alert)
        if alert.event not in self.events:
            self.events.append(alert.event)
        when = alert.timestamp or alert.event.timestamp
        if when < self.first_seen:
            self.first_seen = when
        if when > self.last_seen:
            self.last_seen = when
        if alert.entity not in self.entities:
            self.entities.append(alert.entity)
        for tech in alert.mitre:
            if tech and tech not in self.mitre:
                self.mitre.append(tech)
        self.severity = max_severity([self.severity, alert.severity])
        self.score = round(self.score + alert.score, 2)
