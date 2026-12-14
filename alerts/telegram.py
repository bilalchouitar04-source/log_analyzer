"""Telegram Bot API alert dispatcher (standard library HTTP only)."""

from __future__ import annotations

import json
import logging
import urllib.request
from html import escape

from core.models import Alert, Incident
from .base import DispatchResult, Dispatcher

logger = logging.getLogger(__name__)


class TelegramDispatcher(Dispatcher):
    """Sends alerts to a Telegram chat through a bot token."""

    name = "telegram"

    def __init__(self, config: dict | None = None):
        super().__init__(config)
        settings = config or {}
        self.token = str(settings.get("bot_token", "")).strip()
        self.chat_id = str(settings.get("chat_id", "")).strip()
        self.timeout = int(settings.get("timeout_seconds", 10))

    def send(self, alert: Alert, incident: Incident | None = None) -> DispatchResult:
        if not self.enabled or not self.token or not self.chat_id:
            return DispatchResult(self.name, False, "Telegram is not configured")
        text = escape(self.format_message(alert, incident))
        endpoint = f"https://api.telegram.org/bot{self.token}/sendMessage"
        payload = json.dumps(
            {"chat_id": self.chat_id, "text": text, "parse_mode": "HTML"}
        ).encode("utf-8")
        request = urllib.request.Request(
            endpoint, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = response.read().decode("utf-8", errors="replace")
            result = json.loads(body)
            if not result.get("ok", False):
                return DispatchResult(self.name, False, "Telegram API returned an error")
            return DispatchResult(self.name, True, "sent to Telegram chat")
        except Exception as exc:
            logger.warning("Telegram dispatch failed: %s", exc)
            return DispatchResult(self.name, False, str(exc))
