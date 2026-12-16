"""Parser and timestamp tests against realistic planted-attack logs."""

from __future__ import annotations

from datetime import datetime

from core.ingest import detect_format, read_events
from core.parsers import get_parser, normalize_tokens
from core.parsers.syslog import parse_syslog_timestamp


def test_auth_parser_extracts_brute_force_fields(sample_dir):
    line = "Dec 10 09:10:01 srv-01 sshd[1210]: Failed password for invalid user admin from 203.0.113.50 port 40101 ssh2"
    event = get_parser("auth").parse(line, "auth.log", 1, 100)
    assert event is not None
    assert event.format == "auth"
    assert event.fields["src_ip"] == "203.0.113.50"
    assert event.fields["user"] == "admin"
    assert event.fields["invalid_user"] is True
    assert "<IP>" in event.event_template
    assert "<USER>" in event.event_template
    assert event.offset == 100


def test_web_parser_detects_attack_patterns(sample_dir):
    parser = get_parser("web")
    sqli = parser.parse(
        '203.0.113.50 - - [10/Dec/2026:09:20:01 +0000] "GET /login?username=admin%27%20OR%20%271%27%3D%271 HTTP/1.1" 401 512 "-" "sqlmap/1.5"',
        "access.log",
    )
    traversal = parser.parse(
        '203.0.113.50 - - [10/Dec/2026:09:21:00 +0000] "GET /../../etc/passwd HTTP/1.1" 404 271 "-" "Mozilla/5.0"',
        "access.log",
    )
    assert sqli and "sql_injection" in sqli.fields["attack_patterns"]
    assert traversal and "path_traversal" in traversal.fields["attack_patterns"]
    assert sqli.fields["status"] == 401
    assert sqli.severity == "ERROR"


def test_json_parser_extracts_entities(sample_dir):
    line = (sample_dir / "events.json").read_text(encoding="utf-8").splitlines()[2]
    event = get_parser("json").parse(line, "events.json")
    assert event is not None
    assert event.format == "json"
    assert event.fields["src_ip"] == "198.51.100.20"
    assert event.fields["user"] == "admin_backdoor"
    assert event.severity == "ERROR"


def test_yearless_syslog_timestamp_inference():
    now = datetime(2026, 12, 14, 12, 0, 0)
    december = parse_syslog_timestamp("Dec 10 09:10:01", now)
    january = parse_syslog_timestamp("Jan 02 00:01:00", now)
    assert december == datetime(2026, 12, 10, 9, 10, 1)
    assert january == datetime(2027, 1, 2, 0, 1, 0)


def test_format_autodetection(sample_dir):
    expectations = {
        "auth.log": "auth",
        "access.log": "web",
        "syslog": "syslog",
        "events.json": "json",
    }
    for filename, expected in expectations.items():
        lines = (sample_dir / filename).read_text(encoding="utf-8").splitlines()[:20]
        assert detect_format(lines) == expected


def test_normalize_tokens_is_stable():
    assert normalize_tokens("Failed for 10.0.0.5 from 443 port 0xdeadbeef 42") == (
        "Failed for <IP> from <NUM> port <HEX> <NUM>"
    )


def test_firewall_and_rfc5424_and_web_xss_parsers():
    fw = get_parser("firewall").parse(
        "Dec 10 09:00:00 fw kernel: [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.50 DST=10.0.0.5 PROTO=TCP SPT=55555 DPT=22",
        "ufw.log",
    )
    assert fw is not None
    assert fw.format == "firewall"
    assert fw.fields["src_ip"] == "203.0.113.50"
    assert fw.fields["dst_port"] == "22"
    assert fw.fields["action"] == "BLOCK"
    assert fw.severity == "WARNING"

    rfc5424 = get_parser("syslog").parse(
        "<34>1 2026-12-10T09:10:01Z srv-01 app 123 ID1 - error: disk full",
        "syslog",
    )
    assert rfc5424 is not None
    assert rfc5424.fields["host"] == "srv-01"
    assert rfc5424.fields["process"] == "app"
    assert rfc5424.severity == "ERROR"

    xss = get_parser("web").parse(
        '203.0.113.50 - - [10/Dec/2026:09:20:01 +0000] "GET /search?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1" 200 100 "-" "nikto/2.1"',
        "access.log",
    )
    assert xss is not None
    assert "xss" in xss.fields["attack_patterns"]
    assert "scanner" in xss.fields["attack_patterns"]
    assert xss.severity == "ERROR"


def test_syslog_and_raw_extract_ips_ports_and_users():
    from core.ingest import FallbackParser

    sys_ev = get_parser("syslog").parse(
        "Dec 10 09:31:12 srv-01 sshd[1300]: error: maximum authentication attempts exceeded for invalid user test from 198.51.100.20 port 2222",
        "syslog",
    )
    assert sys_ev is not None
    assert sys_ev.src_ip == "198.51.100.20"
    assert sys_ev.user == "test"
    assert sys_ev.port == "2222"

    raw_ev = FallbackParser().parse(
        "2026-12-10 10:00:00 failed connection from 203.0.113.77 port 8443 https://evil.example/a",
        "custom.log",
    )
    assert raw_ev.format == "raw"
    assert raw_ev.src_ip == "203.0.113.77"
    assert raw_ev.port == "8443"
    assert raw_ev.fields["urls"] == ["https://evil.example/a"]
