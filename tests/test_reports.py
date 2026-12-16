"""HTML report generation tests."""

from __future__ import annotations

from datetime import datetime

from core.correlator import Correlator
from core.detectors.rules import RuleDetector
from core.models import Event, Incident
from reports import HTMLReportGenerator


def test_html_report_contains_incidents_metrics_and_escapes_input(
    config, all_events, tmp_path
):
    alerts = RuleDetector(config).evaluate(all_events)
    incidents = Correlator(config).correlate(alerts)
    malicious = Event(
        timestamp=datetime(2026, 12, 10, 12, 0, 0),
        source="report-test",
        format="raw",
        raw="<script>alert(1)</script>",
        message="<script>alert(1)</script>",
        event_template="<script>",
    )
    generator = HTMLReportGenerator(tmp_path, config)
    path = generator.generate(
        incidents,
        [malicious, *all_events],
        {
            "events": len(all_events) + 1,
            "incidents": len(incidents),
            "open_incidents": len(incidents),
            "critical_incidents": 1,
            "alerts": len(alerts),
            "sources": 4,
            "top_entities": [("203.0.113.50", 6)],
        },
    )
    text = path.read_text(encoding="utf-8")
    assert path.suffix == ".html"
    assert "Intelligent Log Analysis Report" in text
    assert "SSH brute-force from 203.0.113.50" in text
    assert "203.0.113.50" in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "<script>alert(1)</script>" not in text


def test_html_report_handles_no_incidents(tmp_path, config):
    path = HTMLReportGenerator(tmp_path, config).generate([], [], {})
    assert "No incidents were detected" in path.read_text(encoding="utf-8")


def test_incident_render_includes_alert_details(tmp_path, config):
    incident = Incident(
        title="Test incident",
        severity="CRITICAL",
        alerts=[],
        first_seen=datetime(2026, 12, 10),
        last_seen=datetime(2026, 12, 10),
        entities=["203.0.113.50"],
        notes="Escalated to Tier 2",
        mitre=["T1110"],
    )
    gen = HTMLReportGenerator(tmp_path, config)
    text = gen.render([incident], [], {})
    assert "Test incident" in text
    assert "Escalated to Tier 2" in text
    assert "T1110" in text

    json_path = gen.generate_json([incident], [], {"events": 0})
    csv_path = gen.generate_csv([incident])
    assert json_path.suffix == ".json" and "Escalated to Tier 2" in json_path.read_text(encoding="utf-8")
    assert csv_path.suffix == ".csv" and "T1110" in csv_path.read_text(encoding="utf-8")
