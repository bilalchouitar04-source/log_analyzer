"""Coordinates cooldown-guarded alert dispatch across configured channels."""

from __future__ import annotations

from core.models import Alert, Incident
from .base import DispatchResult, Dispatcher
from .cooldown import CooldownGuard
from .email import EmailDispatcher
from .telegram import TelegramDispatcher
from .webhook import WebhookDispatcher


class AlertManager:
    """Creates dispatchers from config and enforces cooldowns before sending."""

    def __init__(self, config: dict):
        settings = config.get("alerts", {})
        self.enabled = bool(settings.get("enabled", False))
        self.auto_dispatch = bool(settings.get("auto_dispatch", False))
        pair_cd = settings.get("per_pair_cooldown_seconds")
        rule_cd = int(settings.get("cooldown_seconds", 900))
        entity_cd = int(settings.get("per_entity_cooldown_seconds", 1800))
        if rule_cd == 0 and entity_cd == 0:
            effective_rule, effective_entity, effective_pair = 0, 0, 0
        elif pair_cd is not None and rule_cd == 900 and entity_cd == 1800:
            effective_rule, effective_entity, effective_pair = 0, 0, int(pair_cd)
        else:
            effective_rule, effective_entity = rule_cd, entity_cd
            effective_pair = int(pair_cd) if pair_cd is not None else 0
        self.guard = CooldownGuard(
            rule_seconds=effective_rule,
            entity_seconds=effective_entity,
            pair_seconds=effective_pair,
            allow_severity_escalation=bool(settings.get("allow_severity_escalation", True)),
        )
        self.dispatchers: list[Dispatcher] = [
            EmailDispatcher(settings.get("email", {})),
            TelegramDispatcher(settings.get("telegram", {})),
            WebhookDispatcher(settings.get("webhook", {})),
        ]

    @staticmethod
    def _incident_for(
        alert: Alert, incidents: list[Incident] | None
    ) -> Incident | None:
        if not incidents:
            return None
        for incident in incidents:
            if any(item is alert for item in incident.alerts):
                return incident
        for incident in incidents:
            if any(
                item.rule_id == alert.rule_id and item.entity == alert.entity
                for item in incident.alerts
            ):
                return incident
        return None

    def dispatch(
        self, alerts: list[Alert], incidents: list[Incident] | None = None
    ) -> list[DispatchResult]:
        """Dispatch allowed alerts; disabled alerts/channels produce no sends."""
        if not self.enabled or not alerts:
            return []
        results: list[DispatchResult] = []
        for alert in alerts:
            if not self.guard.check_and_record(
                alert.rule_id, alert.entity, severity=alert.severity
            ):
                continue
            incident = self._incident_for(alert, incidents)
            for dispatcher in self.dispatchers:
                if dispatcher.enabled:
                    results.append(dispatcher.send(alert, incident))
        return results
