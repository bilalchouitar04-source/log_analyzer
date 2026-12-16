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


def test_distinct_field_and_boolean_operators(config, tmp_path):
    from datetime import datetime, timedelta
    from core.parsers import get_parser

    rules_file = tmp_path / "custom.yaml"
    rules_file.write_text(
        """
version: 1
rules:
  - id: port_scan_distinct
    name: Distinct port scan
    type: threshold_group
    severity: ERROR
    mitre: [T1046]
    match:
      all:
        - {field: fields.action, equals: BLOCK}
        - not: {field: fields.dst_port, equals: "80"}
    group_by: [src_ip]
    distinct_field: fields.dst_port
    window_seconds: 300
    threshold: 3
""",
        encoding="utf-8",
    )
    detector = RuleDetector(config, rules_path=rules_file)
    parser = get_parser("firewall")
    base = datetime(2026, 12, 10, 10, 0, 0)
    # 5 hits to the same port (22) + port 80 (excluded) should NOT trigger threshold=3 distinct ports
    same_port = [
        parser.parse(
            f"Dec 10 10:00:0{i} fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.99 DST=10.0.0.1 PROTO=TCP DPT=22",
            "fw.log",
        )
        for i in range(5)
    ]
    same_port.append(
        parser.parse(
            "Dec 10 10:00:06 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.99 DST=10.0.0.1 PROTO=TCP DPT=80",
            "fw.log",
        )
    )
    assert detector.evaluate([e for e in same_port if e]) == []

    # Adding 2 more distinct ports (443, 3389) hits 3 distinct ports -> triggers with MITRE T1046
    extra = [
        parser.parse(
            f"Dec 10 10:01:0{i} fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.99 DST=10.0.0.1 PROTO=TCP DPT={p}",
            "fw.log",
        )
        for i, p in enumerate((443, 3389))
    ]
    for idx, ev in enumerate(extra):
        if ev:
            ev.timestamp = base + timedelta(seconds=60 + idx)
    alerts = detector.evaluate([e for e in extra if e])
    assert len(alerts) == 1
    assert alerts[0].rule_id == "port_scan_distinct"
    assert alerts[0].mitre == ["T1046"]
