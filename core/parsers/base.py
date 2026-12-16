"""Parser interface, template normalization and a tiny parser registry."""

from __future__ import annotations

import ipaddress
import re
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from ..models import Event

_IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_EXTRACT_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+(?![\w:])")
_KEYED_IP_RE = re.compile(
    r"\b(?:src_ip|source_ip|rhost|client|client_ip|remote_addr|from)\s*[=:\s]\s*"
    r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+)",
    re.I,
)
_DST_IP_RE = re.compile(
    r"\b(?:dst_ip|dst|dest|to)\s*[=:\s]\s*(?P<ip>(?:\d{1,3}\.){3}\d{1,3})",
    re.I,
)
_PORT_EXTRACT_RE = re.compile(r"\b(?:port|dpt|spt)\s*[=:\s]?\s*(\d{1,5})\b", re.I)
_USER_EXTRACT_RE = re.compile(
    r"\b(?:user(?:name)?|actor|uid)\s*[=:]\s*([^\s,;]+)|"
    r"\bfor\s+(?:invalid\s+user\s+)?([A-Za-z0-9_.-]+)\s+from\b",
    re.I,
)
_URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
_EMAIL_EXTRACT_RE = re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
_ACTION_RE = re.compile(
    r"\b(failed|failure|denied|refused|blocked|drop|reject|accepted|opened|created|deleted|started|stopped|error)\b",
    re.I,
)


def _valid_ip(candidate: str) -> str:
    try:
        return str(ipaddress.ip_address(candidate.strip()))
    except ValueError:
        return ""


def extract_context_fields(text: str) -> dict[str, Any]:
    """Extract IPs, ports, users, URLs, emails, and action hints from free-form text."""
    extracted: dict[str, Any] = {}
    if not text:
        return extracted

    keyed = _KEYED_IP_RE.search(text)
    src_ip = _valid_ip(keyed.group("ip")) if keyed else ""
    if not src_ip:
        for match in _IPV4_EXTRACT_RE.findall(text):
            ip = _valid_ip(match)
            if ip:
                src_ip = ip
                break
    if not src_ip:
        for match in _IPV6_EXTRACT_RE.findall(text):
            ip = _valid_ip(match)
            if ip:
                src_ip = ip
                break
    if src_ip:
        extracted["src_ip"] = src_ip

    dst_match = _DST_IP_RE.search(text)
    if dst_match:
        dst_ip = _valid_ip(dst_match.group("ip"))
        if dst_ip and dst_ip != src_ip:
            extracted["dst_ip"] = dst_ip

    port_match = _PORT_EXTRACT_RE.search(text)
    if port_match:
        port_num = int(port_match.group(1))
        if 1 <= port_num <= 65535:
            extracted["port"] = port_num

    user_match = _USER_EXTRACT_RE.search(text)
    if user_match:
        user_val = (user_match.group(1) or user_match.group(2) or "").strip()
        if user_val:
            extracted["user"] = user_val

    urls = _URL_EXTRACT_RE.findall(text)
    if urls:
        extracted["urls"] = urls[:5]

    emails = _EMAIL_EXTRACT_RE.findall(text)
    if emails:
        extracted["emails"] = emails[:5]

    action_match = _ACTION_RE.search(text)
    if action_match:
        extracted["action"] = action_match.group(1).lower()

    return extracted

_TOKEN_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b"), "<EMAIL>"),
    (re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{1,4}:){2,}[0-9a-fA-F:]+(?![\w:])"), "<IP>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), "<IP>"),
    (re.compile(r"\b(?:0x)?[0-9a-fA-F]{8,}\b"), "<HEX>"),
    (re.compile(r"\b\d+\b"), "<NUM>"),
)

_REGISTRY: dict[str, type["BaseParser"]] = {}


def normalize_tokens(text: str) -> str:
    """Replace volatile values with stable tokens such as ``<IP>`` and ``<NUM>``."""
    result = str(text)
    for pattern, token in _TOKEN_PATTERNS:
        result = pattern.sub(token, result)
    return re.sub(r"\s+", " ", result).strip()


class BaseParser(ABC):
    """Base class for all format-specific parsers."""

    name: str = "base"
    priority: int = 0

    @abstractmethod
    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        """Parse one line, returning ``None`` when the line is not this format."""

    def match_score(self, sample_lines: list[str]) -> float:
        """Fraction of sample lines this parser can parse."""
        usable = [line for line in sample_lines if line.strip()]
        if not usable:
            return 0.0
        parsed = sum(
            1
            for index, line in enumerate(usable, start=1)
            if self.parse(line, "detection", index, 0) is not None
        )
        return parsed / len(usable)

    def make_event(
        self,
        *,
        timestamp: datetime,
        source: str,
        raw: str,
        message: str,
        fields: dict[str, Any] | None = None,
        line_number: int = 0,
        offset: int = 0,
        severity: str = "INFO",
        template_message: str | None = None,
    ) -> Event:
        """Build an Event using the exact shared model fields."""
        return Event(
            timestamp=timestamp,
            source=source,
            format=self.name,
            raw=raw,
            message=message,
            event_template=normalize_tokens(template_message or message),
            severity=severity.upper(),
            fields=fields or {},
            line_number=line_number,
            offset=offset,
        )


def register_parser(cls: type[BaseParser]) -> type[BaseParser]:
    """Register a parser class under its ``name``."""
    _REGISTRY[cls.name] = cls
    return cls


def get_parser(name: str) -> BaseParser:
    """Instantiate a registered parser by name."""
    parser_cls = _REGISTRY.get(name)
    if parser_cls is None:
        raise KeyError(f"Unknown parser: {name}")
    return parser_cls()


def registered_parsers() -> dict[str, type[BaseParser]]:
    """Return a copy of the parser registry."""
    return dict(_REGISTRY)
