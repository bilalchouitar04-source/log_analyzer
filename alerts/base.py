"""Dispatcher interface and shared message formatting."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from core.models import Alert, Incident


@dataclass(slots=True)
class DispatchResult:
    """Outcome of one dispatcher attempt."""

    dispatcher: str
    success: bool
    detail: str = ""


class Dispatcher(ABC):
    """Base class for SMTP/Telegram dispatchers."""

    name: str = "base"

    def __init__(self, config: dict | None = None):
        settings = config or {}
        self.enabled = bool(settings.get("enabled", False))

    @staticmethod
    def format_message(alert: Alert, incident: Incident | None = None) -> str:
        lines = [
            f"[{alert.severity}] {alert.name}",
            f"Rule: {alert.rule_id}",
            f"Entity: {alert.entity}",
            f"Time: {(alert.timestamp or alert.event.timestamp):%Y-%m-%d %H:%M:%S}",
            f"Source: {alert.event.source}",
            alert.description,
        ]
        if incident is not None:
            lines.append(f"Incident #{incident.id or 'new'}: {incident.title}")
            lines.append(f"Related alerts: {len(incident.alerts)}")
        return "\n".join(lines)

    @abstractmethod
    def send(self, alert: Alert, incident: Incident | None = None) -> DispatchResult:
        """Deliver one alert; never raise on configuration or network errors."""
