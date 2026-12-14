"""Groups related alerts into Incident objects using entity and time proximity."""

from __future__ import annotations

from datetime import datetime, timedelta

from .models import Alert, Incident, max_severity


class Correlator:
    """Clusters alerts into incidents, merging into existing open incidents."""

    def __init__(self, config: dict):
        self.window_seconds = int(
            config.get("detectors", {}).get("correlation_window_seconds", 600)
        )

    @staticmethod
    def _summary(incident: Incident) -> str:
        entities = ", ".join(incident.entities) or "unknown"
        names = sorted({alert.name for alert in incident.alerts})
        return f"{len(incident.alerts)} detection(s) from {entities}: {', '.join(names)}"

    @staticmethod
    def _new_incident(alert: Alert) -> Incident:
        when = alert.timestamp or alert.event.timestamp
        return Incident(
            title=alert.name or alert.rule_id.replace("_", " ").title(),
            severity=alert.severity,
            alerts=[alert],
            first_seen=when,
            last_seen=when,
            entities=[alert.entity],
            events=[alert.event],
            score=alert.score,
            summary=f"Detection from {alert.entity}: {alert.name}",
        )

    def _is_related(self, incident: Incident, alert: Alert) -> bool:
        if alert.entity not in incident.entities:
            return False
        when = alert.timestamp or alert.event.timestamp
        slack = timedelta(seconds=self.window_seconds)
        return incident.first_seen - slack <= when <= incident.last_seen + slack

    def correlate(
        self, alerts: list[Alert], existing: list[Incident] | None = None
    ) -> list[Incident]:
        """Attach alerts to existing incidents or create new ones."""
        incidents = list(existing or [])
        for alert in sorted(alerts, key=lambda item: item.timestamp or item.event.timestamp):
            candidates = [
                incident for incident in incidents if self._is_related(incident, alert)
            ]
            if candidates:
                target = min(
                    candidates,
                    key=lambda incident: abs(
                        ((alert.timestamp or alert.event.timestamp) - incident.last_seen).total_seconds()
                    ),
                )
                target.add_alert(alert)
                target.summary = self._summary(target)
            else:
                incidents.append(self._new_incident(alert))
        for incident in incidents:
            incident.severity = max_severity(
                [alert.severity for alert in incident.alerts], incident.severity
            )
        return incidents
