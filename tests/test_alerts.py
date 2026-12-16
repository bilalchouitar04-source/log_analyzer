"""Alert dispatcher and cooldown tests (no real network traffic)."""

from __future__ import annotations

import json
import smtplib
import urllib.request
from datetime import datetime, timedelta

from alerts import (
    AlertManager,
    CooldownGuard,
    EmailDispatcher,
    TelegramDispatcher,
    WebhookDispatcher,
)
from alerts.base import DispatchResult, Dispatcher
from core.models import Alert, Event


def make_alert(rule_id: str = "test_rule", entity: str = "203.0.113.50") -> Alert:
    event = Event(
        timestamp=datetime(2026, 12, 10, 9, 10, 1),
        source="alert-test",
        format="auth",
        raw="Failed password for invalid user admin from 203.0.113.50 port 1 ssh2",
        message="Failed password for invalid user admin from 203.0.113.50 port 1 ssh2",
        event_template="Failed password for <USER> from <IP> port <NUM> ssh2",
        fields={"src_ip": entity, "user": "admin"},
        severity="WARNING",
    )
    return Alert(
        rule_id=rule_id,
        name="Test alert",
        severity="ERROR",
        event=event,
        entity=entity,
        description="Synthetic test alert.",
    )


def test_cooldown_guard_enforces_rule_and_entity_windows():
    now = datetime(2026, 12, 10, 12, 0, 0)
    guard = CooldownGuard(rule_seconds=60, entity_seconds=120)
    assert guard.check_and_record("rule_a", "entity_a", now)
    assert not guard.check_and_record("rule_a", "entity_a", now + timedelta(seconds=30))
    assert not guard.check_and_record("rule_b", "entity_a", now + timedelta(seconds=30))
    assert not guard.check_and_record("rule_a", "entity_b", now + timedelta(seconds=30))
    assert guard.check_and_record("rule_a", "entity_b", now + timedelta(seconds=90))


class FakeDispatcher(Dispatcher):
    name = "fake"

    def send(self, alert, incident=None) -> DispatchResult:
        return DispatchResult(self.name, True, "ok")


def test_alert_manager_disabled_and_enabled(config):
    alert = make_alert()
    assert AlertManager(config).dispatch([alert]) == []

    config["alerts"]["enabled"] = True
    config["alerts"]["cooldown_seconds"] = 0
    config["alerts"]["per_entity_cooldown_seconds"] = 0
    manager = AlertManager(config)
    manager.dispatchers = [FakeDispatcher({"enabled": True})]
    results = manager.dispatch([alert, alert])
    assert len(results) == 2 and all(result.success for result in results)


def test_alert_manager_cooldown_suppresses_burst(config):
    config["alerts"]["enabled"] = True
    config["alerts"]["cooldown_seconds"] = 3600
    config["alerts"]["per_entity_cooldown_seconds"] = 3600
    manager = AlertManager(config)
    manager.dispatchers = [FakeDispatcher({"enabled": True})]
    assert len(manager.dispatch([make_alert(), make_alert()])) == 1


def test_email_dispatcher_with_fake_smtp(monkeypatch):
    class FakeSMTP:
        def __init__(self, *args, **kwargs):
            self.messages = []

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def ehlo(self):
            return (250, b"ok")

        def starttls(self, context=None):
            return None

        def login(self, user, password):
            return None

        def send_message(self, message):
            self.messages.append(message)

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    dispatcher = EmailDispatcher(
        {
            "enabled": True,
            "smtp_host": "smtp.example.test",
            "smtp_port": 587,
            "use_tls": True,
            "username": "user",
            "password": "secret",
            "sender": "alerts@example.test",
            "recipients": ["ops@example.test"],
        }
    )
    result = dispatcher.send(make_alert())
    assert result.success
    assert "ops@example.test" in result.detail


def test_telegram_dispatcher_with_fake_http(monkeypatch):
    captured: list[bytes] = []

    class FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b'{"ok": true, "result": {}}'

    def fake_urlopen(request, timeout=None):
        captured.append(request.data or b"")
        return FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    dispatcher = TelegramDispatcher(
        {"enabled": True, "bot_token": "fake-token", "chat_id": "12345"}
    )
    result = dispatcher.send(make_alert())
    assert result.success
    payload = json.loads(captured[0])
    assert payload["chat_id"] == "12345"
    assert "Test alert" in payload["text"]


def test_disabled_dispatchers_do_not_send():
    alert = make_alert()
    assert not EmailDispatcher({}).send(alert).success
    assert not TelegramDispatcher({}).send(alert).success
    assert not WebhookDispatcher({}).send(alert).success


def test_webhook_dispatcher_and_pair_escalation(monkeypatch):
    posted: list[bytes] = []

    class FakeResponse:
        status = 204

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def fake_urlopen(request, timeout=None):
        posted.append(request.data or b"")
        return FakeResponse()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    wh = WebhookDispatcher({"enabled": True, "url": "https://hooks.example.test/abc", "format": "slack"})
    res = wh.send(make_alert())
    assert res.success
    assert "text" in json.loads(posted[0])

    # Pair cooldown with severity escalation allows CRITICAL right after WARNING
    now = datetime(2026, 12, 10, 12, 0, 0)
    guard = CooldownGuard(rule_seconds=0, entity_seconds=0, pair_seconds=900, allow_severity_escalation=True)
    assert guard.check_and_record("web_404", "203.0.113.50", now, severity="WARNING")
    assert not guard.check_and_record("web_404", "203.0.113.50", now + timedelta(seconds=10), severity="WARNING")
    assert guard.check_and_record("web_404", "203.0.113.50", now + timedelta(seconds=10), severity="CRITICAL")
    assert guard.check_and_record("web_404", "198.51.100.20", now + timedelta(seconds=10), severity="WARNING")
