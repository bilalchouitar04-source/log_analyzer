"""Webhook alert dispatcher (generic JSON, Slack, and Discord compatible)."""

from __future__ import annotations

import json
import logging
import urllib.request

from core.models import Alert, Incident
from .base import DispatchResult, Dispatcher

logger = logging.getLogger(__name__)


class WebhookDispatcher(Dispatcher):
    """Posts alerts as JSON to a webhook URL (generic, Slack, or Discord)."""

    name = "webhook"

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        settings = config or {}
        self.url = str(settings.get("url", "")).strip()
        self.format = str(settings.get("format", "generic")).strip().lower()
        self.timeout = int(settings.get("timeout_seconds", 10))

    def build_payload(self, alert: Alert, incident: Incident | None = None) -> dict:
        text = self.format_message(alert, incident)
        if self.format == "slack":
            return {"text": text}
        if self.format == "discord":
            return {"content": text[:1900]}
        return {
            "rule_id": alert.rule_id,
            "name": alert.name,
            "severity": alert.severity,
            "entity": alert.entity,
            "timestamp": (alert.timestamp or alert.event.timestamp).isoformat(),
            "source": alert.event.source,
            "description": alert.description,
            "score": alert.score,
            "mitre": alert.mitre,
            "incident_id": incident.id if incident else None,
            "incident_title": incident.title if incident else None,
        }

    def send(self, alert: Alert, incident: Incident | None = None) -> DispatchResult:
        if not self.enabled or not self.url:
            return DispatchResult(self.name, False, "Webhook is not configured")
        data = json.dumps(self.build_payload(alert, incident)).encode("utf-8")
        request = urllib.request.Request(
            self.url, data=data, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                status = getattr(response, "status", 200)
            if 200 <= int(status) < 300:
                return DispatchResult(self.name, True, f"sent to webhook ({self.format})")
            return DispatchResult(self.name, False, f"Webhook returned HTTP {status}")
        except Exception as exc:
            logger.warning("Webhook dispatch failed: %s", exc)
            return DispatchResult(self.name, False, str(exc))
