"""RFC 3164 / RFC 5424 syslog parsing and shared yearless timestamp handling."""

from __future__ import annotations

import calendar
import re
from datetime import datetime

from ..models import Event
from .base import BaseParser, extract_context_fields, register_parser

PREFIX_RE = re.compile(
    r"^(?:<\d{1,3}>)?"
    r"(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\S+)"
    r"\s+(?P<host>\S+)\s+(?P<process>[\w./-]+)"
    r"(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
RFC5424_RE = re.compile(
    r"^<(?P<pri>\d{1,3})>(?P<version>\d+)\s+"
    r"(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<pid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?P<sd>-|(?:\[[^\]]*\])+)\s*(?P<message>.*)$"
)
MONTHS = {
    name: index
    for index, name in enumerate(calendar.month_abbr)
    if name
}

_SEVERITY_HINTS = (
    (re.compile(r"\b(critical|fatal|panic)\b", re.I), "CRITICAL"),
    (re.compile(r"\b(error|failed|failure|denied|refused|attack)\b", re.I), "ERROR"),
    (re.compile(r"\b(warn|warning)\b", re.I), "WARNING"),
    (re.compile(r"\b(accepted|opened|started)\b", re.I), "NOTICE"),
)


def _localize(value: datetime) -> datetime:
    """Convert aware timestamps to naive local time for consistent storage."""
    return value.astimezone().replace(tzinfo=None) if value.tzinfo else value


def infer_year(month: int, now: datetime | None = None) -> int:
    """Infer the year of a yearless syslog month using a rolling window."""
    reference = now or datetime.now()
    delta = month - reference.month
    if delta > 1:
        return reference.year - 1
    if delta < -1:
        return reference.year + 1
    return reference.year


def parse_syslog_timestamp(value: str, now: datetime | None = None) -> datetime | None:
    """Parse syslog timestamps, including yearless RFC 3164 and ISO-8601 values."""
    text = value.strip()
    if text == "-":
        return None
    try:
        iso_text = text.replace("Z", "+00:00").replace(",", ".")
        return _localize(datetime.fromisoformat(iso_text))
    except ValueError:
        pass
    match = re.match(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$", text)
    if not match:
        return None
    month_name, day, hour, minute, second = match.groups()
    month = MONTHS.get(month_name.title())
    if month is None:
        return None
    year = infer_year(month, now)
    day = min(int(day), calendar.monthrange(year, month)[1])
    try:
        return datetime(year, month, day, int(hour), int(minute), int(second))
    except ValueError:
        return None


def split_prefix(line: str) -> tuple[datetime, str, str, str, str]:
    """Split a syslog line (RFC 3164 or RFC 5424) into timestamp, host, process, pid and message."""
    stripped = line.strip()
    rfc5424 = RFC5424_RE.match(stripped)
    if rfc5424:
        timestamp = parse_syslog_timestamp(rfc5424.group("ts")) or datetime.now()
        pid = rfc5424.group("pid")
        return (
            timestamp,
            rfc5424.group("host"),
            rfc5424.group("app"),
            "" if pid == "-" else pid,
            rfc5424.group("message").strip(),
        )
    match = PREFIX_RE.match(stripped)
    if not match:
        return datetime.now(), "unknown", "unknown", "", stripped
    timestamp = parse_syslog_timestamp(match.group("ts")) or datetime.now()
    return (
        timestamp,
        match.group("host"),
        match.group("process"),
        match.group("pid") or "",
        match.group("message").strip(),
    )


def severity_from_text(text: str, default: str = "INFO") -> str:
    """Assign a severity heuristically from free-form log text."""
    for pattern, severity in _SEVERITY_HINTS:
        if pattern.search(text):
            return severity
    return default


@register_parser
class SyslogParser(BaseParser):
    name = "syslog"
    priority = 10

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        stripped = line.strip()
        if not stripped or not (PREFIX_RE.match(stripped) or RFC5424_RE.match(stripped)):
            return None
        timestamp, host, process, pid, message = split_prefix(stripped)
        if not message:
            return None
        fields: dict[str, object] = {
            "host": host,
            "process": process,
            "pid": pid,
            "facility": process,
        }
        for key, value in extract_context_fields(message).items():
            fields.setdefault(key, value)
        return self.make_event(
            timestamp=timestamp,
            source=source,
            raw=line,
            message=message,
            fields=fields,
            line_number=line_number,
            offset=offset,
            severity=severity_from_text(message),
        )
