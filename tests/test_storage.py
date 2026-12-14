"""SQLite storage round-trip and checkpoint tests."""

from __future__ import annotations

from datetime import datetime

from core.correlator import Correlator
from core.detectors.rules import RuleDetector
from core.storage import Storage


def test_event_persistence_is_idempotent(storage: Storage, all_events):
    assert storage.save_events(all_events) == len(all_events)
    assert storage.save_events(all_events) == 0
    rows = storage.get_events(limit=1000)
    assert len(rows) == len(all_events)
    filtered = storage.get_events(search="admin_backdoor")
    assert filtered and all("admin_backdoor" in row.raw for row in filtered)
    assert storage.get_events(source=all_events[0].source)
    assert storage.get_events(since=datetime(2030, 1, 1)) == []


def test_incident_roundtrip(storage: Storage, config, all_events):
    alerts = RuleDetector(config).evaluate(all_events)
    incident = Correlator(config).correlate(alerts)[0]
    incident_id = storage.save_incident(incident)
    loaded = storage.get_incident(incident_id)
    assert loaded is not None
    assert loaded.title == incident.title
    assert len(loaded.alerts) == len(incident.alerts)
    assert loaded.alerts[0].event.event_template == incident.alerts[0].event.event_template
    storage.update_incident_status(incident_id, "closed")
    assert storage.get_incidents(status="closed")[0].id == incident_id
    assert storage.metrics()["incidents"] == 1


def test_baselines_and_offsets(storage: Storage):
    assert storage.get_baseline("statistical") is None
    storage.set_baseline("statistical", {"observed": 3})
    assert storage.get_baseline("statistical") == {"observed": 3}
    assert storage.get_offset("fake.log") == 0
    storage.set_offset("fake.log", 4096)
    assert storage.get_offset("fake.log") == 4096
