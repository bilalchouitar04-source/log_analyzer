"""Parser interface, template normalization and a tiny parser registry."""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any

from ..models import Event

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
