"""Statistical detector warm-up, z-score and new-entity tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

from core.detectors.statistical import StatisticalDetector
from core.models import Event


def make_event(entity: str, when: datetime, *, raw: str = "GET / HTTP/1.1 200") -> Event:
    return Event(
        timestamp=when,
        source="stat-test",
        format="web",
        raw=raw,
        message=raw,
        event_template="<IP> GET / <NUM>",
        fields={"src_ip": entity},
    )


def tuned_config(**overrides):
    settings = {
        "warmup_events": 10,
        "min_samples": 5,
        "bucket_seconds": 60,
        "zscore_threshold": 2.0,
        **overrides,
    }
    return {"detectors": {"enabled": {"statistical": True}, "statistical": settings}}


def test_warmup_then_anomaly_and_new_entity():
    detector = StatisticalDetector(tuned_config())
    start = datetime(2026, 12, 10, 0, 0, 0)
    warmup = [make_event("attacker", start + timedelta(minutes=i)) for i in range(10)]
    assert detector.observe(warmup) == []

    newcomer = detector.observe([make_event("new-entity", start + timedelta(minutes=10))])
    assert [alert.rule_id for alert in newcomer] == ["stat_new_entity"]

    burst = [
        make_event("attacker", start + timedelta(minutes=11, seconds=i))
        for i in range(6)
    ]
    alerts = detector.observe(burst)
    assert any(alert.rule_id == "stat_zscore" for alert in alerts)
    assert detector.state["warmed_up"] is True


def test_state_roundtrip_preserves_warmup():
    detector = StatisticalDetector(tuned_config())
    start = datetime(2026, 12, 10, 0, 0, 0)
    detector.observe([make_event("attacker", start + timedelta(minutes=i)) for i in range(10)])
    snapshot = json.loads(json.dumps(detector.state_snapshot()))

    restored = StatisticalDetector(tuned_config())
    restored.load_state(snapshot)
    assert restored.state["warmed_up"] is True
    burst = [
        make_event("attacker", start + timedelta(minutes=12 + i // 6))
        for i in range(6)
    ]
    assert any(
        alert.rule_id == "stat_zscore" for alert in restored.observe(burst)
    )


def test_disabled_detector_is_silent():
    config = tuned_config()
    config["detectors"]["enabled"]["statistical"] = False
    detector = StatisticalDetector(config)
    assert detector.observe([make_event("attacker", datetime.now())] * 30) == []
