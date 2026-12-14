"""Rule detection tests against the planted attacks in sample logs."""

from __future__ import annotations

from core.detectors.rules import RuleDetector
from core.models import Event


def _ids(alerts) -> set[str]:
    return {alert.rule_id for alert in alerts}


def test_rule_detector_finds_planted_attacks(config, all_events: list[Event]):
    detector = RuleDetector(config)
    alerts = detector.evaluate(all_events)
    found = _ids(alerts)
    assert "ssh_brute_force" in found
    assert "root_login_from_remote" in found
    assert "sudo_privilege_failures" in found
    assert "sql_injection_attempt" in found
    assert "path_traversal_attempt" in found
    assert "web_404_burst" in found
    assert "privileged_user_created" in found
    brute = next(alert for alert in alerts if alert.rule_id == "ssh_brute_force")
    assert brute.entity == "203.0.113.50"
    assert brute.severity == "CRITICAL"
    assert "<IP>" in brute.event.event_template


def test_disabled_rules_stay_silent(config, all_events: list[Event]):
    config["detectors"]["enabled"]["rules"] = False
    assert RuleDetector(config).evaluate(all_events) == []


def test_rule_repeat_suppresses_burst_spam(config, all_events: list[Event]):
    detector = RuleDetector(config)
    first = detector.evaluate(all_events)
    second = detector.evaluate(all_events)
    assert _ids(first) & _ids(second) == set()
