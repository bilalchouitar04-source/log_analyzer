"""ML detector warm-up, anomaly scoring and sklearn fallback tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta

import core.detectors.ml as ml_module
from core.detectors.ml import MlDetector
from core.models import Event


def make_normal(index: int) -> Event:
    when = datetime(2026, 12, 10) + timedelta(minutes=index)
    return Event(
        timestamp=when,
        source="ml-test",
        format="web",
        raw=f"GET /page/{index} HTTP/1.1 200 100",
        message=f"GET /page/{index} 200",
        event_template="GET /page/<NUM> <NUM>",
        fields={"src_ip": "192.168.1.10", "status": 200},
        severity="INFO",
    )


def make_anomaly() -> Event:
    return Event(
        timestamp=datetime(2026, 12, 10, 2, 0, 0),
        source="ml-test",
        format="web",
        raw="POST /login?username=admin%27%20OR%201=1 HTTP/1.1 999 " + "A" * 600,
        message="suspicious request",
        event_template="POST /login <NUM>",
        fields={
            "src_ip": "203.0.113.50",
            "status": 999,
            "attack_patterns": ["sql_injection"],
            "src_ip_class": "public",
        },
        severity="CRITICAL",
    )


def tuned_config(**overrides):
    settings = {
        "warmup_events": 40,
        "min_samples": 40,
        "contamination": 0.02,
        "score_threshold": -0.35,
        **overrides,
    }
    return {"detectors": {"enabled": {"ml": True}, "ml": settings}}


def test_warmup_then_anomaly():
    detector = MlDetector(tuned_config())
    assert detector.observe([make_normal(i) for i in range(40)]) == []
    assert detector.warmed_up is True
    alerts = detector.observe([make_anomaly()])
    assert any(alert.rule_id == "ml_anomaly" for alert in alerts)
    assert alerts[0].entity == "203.0.113.50"
    assert "score" in alerts[0].description


def test_small_samples_do_not_crash():
    detector = MlDetector(tuned_config(warmup_events=10, min_samples=20))
    assert detector.observe([make_normal(i) for i in range(10)]) == []
    assert detector.observe([make_normal(i) for i in range(10, 15)]) == []


def test_state_roundtrip():
    detector = MlDetector(tuned_config())
    detector.observe([make_normal(i) for i in range(40)])
    snapshot = json.loads(json.dumps(detector.state_snapshot()))
    restored = MlDetector(tuned_config())
    restored.load_state(snapshot)
    assert restored.warmed_up is True
    assert restored.observe([make_anomaly()])


def test_fallback_without_sklearn(monkeypatch):
    monkeypatch.setattr(ml_module, "SKLEARN_AVAILABLE", False)
    monkeypatch.setattr(ml_module, "np", None)
    detector = MlDetector(tuned_config(score_threshold=-0.5))
    assert detector.observe([make_normal(i) for i in range(40)]) == []
    assert detector.observe([make_anomaly()])


def test_disabled_detector_is_silent():
    config = tuned_config()
    config["detectors"]["enabled"]["ml"] = False
    detector = MlDetector(config)
    assert detector.observe([make_anomaly()] * 60) == []


def test_mid_batch_refit_preserves_event_alignment_and_does_not_skip():
    detector = MlDetector(tuned_config(warmup_events=20, min_samples=10, fit_interval=20, max_samples=100))
    assert detector.observe([make_normal(i) for i in range(20)]) == []

    # Anomaly on the exact 20th event (previously skipped by fit_interval reset)
    batch_at_boundary = [make_normal(20 + i) for i in range(19)] + [make_anomaly()]
    alerts = detector.observe(batch_at_boundary)
    assert any(a.event.message == "suspicious request" and a.entity == "203.0.113.50" for a in alerts)

    # Anomaly after a 25-event batch still attaches to the exact anomaly Event object
    batch_past_boundary = [make_normal(50 + i) for i in range(24)] + [make_anomaly()]
    alerts2 = detector.observe(batch_past_boundary)
    assert any(a.event.message == "suspicious request" and a.entity == "203.0.113.50" for a in alerts2)
    assert len(detector.samples) <= 100
