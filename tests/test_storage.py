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


def test_rotation_same_offset_and_notes_and_clear(storage: Storage, config, all_events):
    from core.models import Event

    e1 = Event(
        timestamp=datetime(2026, 12, 10, 12, 0, 0),
        source="rot.log",
        format="raw",
        raw="first rotated line",
        message="first rotated line",
        event_template="first rotated line",
        offset=20,
    )
    e2 = Event(
        timestamp=datetime(2026, 12, 10, 12, 1, 0),
        source="rot.log",
        format="raw",
        raw="new!! rotated line",
        message="new!! rotated line",
        event_template="new!! rotated line",
        offset=20,  # same byte offset after rotation, different content
    )
    assert storage.save_events([e1]) == 1
    assert storage.save_events([e1]) == 0  # idempotent
    assert storage.save_events([e2]) == 1  # not dropped!
    assert storage.count_events(source="rot.log") == 2
    assert storage.severity_breakdown().get("INFO") == 2
    assert storage.format_breakdown().get("raw") == 2

    alerts = RuleDetector(config).evaluate(all_events)
    inc = Correlator(config).correlate(alerts)[0]
    inc_id = storage.save_incident(inc)
    storage.update_incident(inc_id, status="investigating", notes="Checked with SOC")
    loaded = storage.get_incident(inc_id)
    assert loaded is not None and loaded.status == "investigating"
    assert loaded.notes == "Checked with SOC"

    storage.clear_all()
    assert storage.metrics()["events"] == 0
    assert storage.metrics()["incidents"] == 0


def test_clear_all_recovers_from_desynced_fts_triggers(tmp_path):
    import sqlite3

    db_path = tmp_path / "desynced.db"
    st = Storage(db_path)
    st.initialize()
    # Simulate a legacy DB with events present while FTS shadow table is empty/desynced
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """INSERT INTO events (timestamp, source, format, raw, message, event_template,
               severity, fields, line_number, offset, content_hash)
               VALUES ('2026-12-10T10:00:00', 'x.log', 'raw', 'hello', 'hello', 'hello',
                       'INFO', '{}', 1, 5, 'abc')"""
        )
        conn.execute("DELETE FROM events_fts")
        conn.commit()
    st.clear_all()
    assert st.metrics()["events"] == 0
    st.close()
