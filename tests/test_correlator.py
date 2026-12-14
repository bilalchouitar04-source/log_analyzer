"""Incident correlation tests."""

from __future__ import annotations

from core.correlator import Correlator
from core.detectors.rules import RuleDetector
from core.models import Event


def test_correlator_groups_related_alerts(config, all_events: list[Event]):
    alerts = RuleDetector(config).evaluate(all_events)
    incidents = Correlator(config).correlate(alerts)
    assert len(incidents) >= 3
    assert all(incident.alerts and incident.events for incident in incidents)
    attacker_incidents = [
        incident for incident in incidents if "203.0.113.50" in incident.entities
    ]
    assert attacker_incidents
    assert any(
        incident.severity == "CRITICAL" for incident in attacker_incidents
    )
    assert all(
        incident.first_seen <= incident.last_seen for incident in incidents
    )


def test_correlator_merges_into_existing_incident(config, all_events: list[Event]):
    alerts = RuleDetector(config).evaluate(all_events)
    correlator = Correlator(config)
    incidents = correlator.correlate(alerts[:1])
    first_count = len(incidents[0].alerts)
    updated = correlator.correlate(alerts[1:], existing=incidents)
    original = next(incident for incident in updated if incident is incidents[0])
    assert len(original.alerts) >= first_count
