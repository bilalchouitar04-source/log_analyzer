"""JSON-lines event parser."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from ..models import Event
from .base import BaseParser, extract_context_fields, normalize_tokens, register_parser

_TIMESTAMP_KEYS = ("timestamp", "@timestamp", "time", "datetime", "ts")
_MESSAGE_KEYS = ("message", "msg", "event", "log", "text")
_SEVERITY_KEYS = ("severity", "level", "loglevel")
_IP_KEYS = ("src_ip", "source_ip", "ip", "remote_addr", "client_ip", "client")
_USER_KEYS = ("user", "username", "uid", "actor")


def _parse_timestamp(value: Any) -> datetime:
    if isinstance(value, (int, float)):
        seconds = value / 1000 if value > 1e11 else value
        try:
            return datetime.fromtimestamp(seconds, tz=timezone.utc).astimezone().replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            return datetime.now()
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            return parsed.astimezone().replace(tzinfo=None) if parsed.tzinfo else parsed
        except ValueError:
            for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%b/%Y:%H:%M:%S %z"):
                try:
                    parsed = datetime.strptime(value, fmt)
                    return parsed.astimezone().replace(tzinfo=None) if parsed.tzinfo else parsed
                except ValueError:
                    continue
    return datetime.now()


def _first(payload: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in payload and payload[key] not in (None, ""):
            return payload[key]
    return None


@register_parser
class JsonParser(BaseParser):
    name = "json"
    priority = 40

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        try:
            payload = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            return None
        if not isinstance(payload, dict):
            return None

        message_value = _first(payload, _MESSAGE_KEYS)
        message = str(message_value) if message_value is not None else json.dumps(payload, sort_keys=True)
        severity = str(_first(payload, _SEVERITY_KEYS) or "INFO").upper()
        severity = {"WARN": "WARNING", "ERR": "ERROR", "FATAL": "CRITICAL"}.get(severity, severity)
        ip_value = _first(payload, _IP_KEYS)
        user_value = _first(payload, _USER_KEYS)

        fields = dict(payload)
        if ip_value:
            fields["src_ip"] = str(ip_value)
        if user_value:
            fields["user"] = str(user_value)
        if "status_code" in payload and "status" not in fields:
            fields["status"] = payload["status_code"]
        for key, value in extract_context_fields(message).items():
            fields.setdefault(key, value)
        fields["payload"] = payload

        return self.make_event(
            timestamp=_parse_timestamp(_first(payload, _TIMESTAMP_KEYS)),
            source=source,
            raw=line,
            message=message,
            fields=fields,
            line_number=line_number,
            offset=offset,
            severity=severity if severity in {"DEBUG", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"} else "INFO",
            template_message=normalize_tokens(message),
        )
