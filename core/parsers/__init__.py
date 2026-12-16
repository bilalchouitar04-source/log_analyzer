"""Parser package: importing it registers all built-in parsers."""

from .base import (
    BaseParser,
    get_parser,
    normalize_tokens,
    register_parser,
    registered_parsers,
)
from .auth import AuthParser
from .firewall import FirewallParser
from .json import JsonParser
from .syslog import SyslogParser
from .web import WebParser

__all__ = [
    "AuthParser",
    "BaseParser",
    "FirewallParser",
    "JsonParser",
    "SyslogParser",
    "WebParser",
    "get_parser",
    "normalize_tokens",
    "register_parser",
    "registered_parsers",
]
