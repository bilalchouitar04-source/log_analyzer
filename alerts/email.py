"""SMTP email alert dispatcher."""

from __future__ import annotations

import logging
import smtplib
import ssl
from email.message import EmailMessage

from core.models import Alert, Incident
from .base import DispatchResult, Dispatcher

logger = logging.getLogger(__name__)


class EmailDispatcher(Dispatcher):
    """Sends plain-text alerts through SMTP with optional STARTTLS."""

    name = "email"

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        settings = config or {}
        self.host = str(settings.get("smtp_host", "")).strip()
        self.port = int(settings.get("smtp_port", 587))
        self.use_tls = bool(settings.get("use_tls", True))
        self.username = str(settings.get("username", "")).strip()
        self.password = str(settings.get("password", ""))
        self.sender = str(settings.get("sender", "")).strip() or self.username
        self.recipients = [str(item) for item in settings.get("recipients", []) if item]

    def send(self, alert: Alert, incident: Incident | None = None) -> DispatchResult:
        if not self.enabled or not self.host or not self.recipients:
            return DispatchResult(self.name, False, "SMTP is not configured")
        message = EmailMessage()
        message["Subject"] = f"[{alert.severity}] {alert.name} - {alert.entity}"
        message["From"] = self.sender or "log-analyzer@localhost"
        message["To"] = ", ".join(self.recipients)
        message.set_content(self.format_message(alert, incident))
        try:
            with smtplib.SMTP(self.host, self.port, timeout=10) as client:
                client.ehlo()
                if self.use_tls:
                    client.starttls(context=ssl.create_default_context())
                    client.ehlo()
                if self.username:
                    client.login(self.username, self.password)
                client.send_message(message)
            return DispatchResult(self.name, True, f"sent to {', '.join(self.recipients)}")
        except Exception as exc:
            logger.warning("Email dispatch failed: %s", exc)
            return DispatchResult(self.name, False, str(exc))

    def test_connection(self) -> bool:
        """Optional connectivity check used by GUI/tests."""
        if not self.enabled or not self.host:
            return False
        try:
            with smtplib.SMTP(self.host, self.port, timeout=5) as client:
                client.ehlo()
            return True
        except Exception as exc:
            logger.warning("SMTP connection test failed: %s", exc)
            return False
