"""Enrichment tests, including missing optional GeoIP database."""

from __future__ import annotations

from core.detectors.rules import RuleDetector
from core.enrich import Enricher
from core.models import Event


def test_enricher_handles_missing_geoip_and_classifies_ips(config):
    config["enrichment"]["geoip_database"] = "does/not/exist.mmdb"
    enricher = Enricher(config)
    assert enricher.reader is None
    assert enricher.ip_info("192.168.1.20")["ip_class"] == "private"
    assert enricher.ip_info("127.0.0.1")["ip_class"] == "private"
    assert enricher.ip_info("203.0.113.50")["ip_class"] == "public"
    assert enricher.ip_info("not-an-ip")["ip_class"] == "invalid"
    assert enricher.ip_info("203.0.113.50") == enricher.ip_info("203.0.113.50")
    enricher.close()


def test_event_and_alert_scoring(config, all_events: list[Event]):
    config["enrichment"]["geoip_database"] = ""
    enricher = Enricher(config)
    alerts = RuleDetector(config).evaluate(all_events)
    for alert in alerts:
        enricher.enrich_event(alert.event)
        enricher.enrich_alert(alert)
    sqli = next(alert for alert in alerts if alert.rule_id == "sql_injection_attempt")
    assert sqli.event.fields["src_ip_class"] == "public"
    assert sqli.event.fields["severity_score"] >= 10
    assert sqli.score > 1.0
    assert sqli.severity == "CRITICAL"
    enricher.close()
