"""Apache/nginx combined access-log parser with attack pattern hints."""

from __future__ import annotations

import re
from datetime import datetime
from urllib.parse import parse_qs, unquote, urlparse

from ..models import Event
from .base import BaseParser, register_parser

COMBINED = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+(?P<protocol>[^"]+)"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)
SQLI_RE = re.compile(
    r"('|%27|\")\s*(or|and)\s|union\s+select|sleep\s*\(|benchmark\s*\(|--\s|or\s+1\s*=\s*1",
    re.I,
)
TRAVERSAL_RE = re.compile(r"(\.\./|\.\.\\|%2e%2e|%252e)", re.I)


@register_parser
class WebParser(BaseParser):
    name = "web"
    priority = 20

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        match = COMBINED.match(line.strip())
        if not match:
            return None
        parts = match.groupdict()
        try:
            timestamp = datetime.strptime(parts["ts"], "%d/%b/%Y:%H:%M:%S %z")
            timestamp = timestamp.astimezone().replace(tzinfo=None)
        except ValueError:
            timestamp = datetime.now()

        path = parts["path"]
        decoded = unquote(path)
        patterns: list[str] = []
        if SQLI_RE.search(decoded):
            patterns.append("sql_injection")
        if TRAVERSAL_RE.search(decoded):
            patterns.append("path_traversal")

        parsed = urlparse(decoded)
        query = parse_qs(parsed.query, keep_blank_values=True)
        status = int(parts["status"])
        severity = "ERROR" if patterns or status >= 500 else "WARNING" if status >= 400 else "INFO"
        fields: dict[str, object] = {
            "src_ip": parts["ip"],
            "method": parts["method"],
            "path": path,
            "path_decoded": decoded,
            "status": status,
            "bytes": parts["bytes"],
            "user_agent": parts.get("agent") or "",
            "referer": parts.get("referer") or "",
            "query": query,
            "attack_patterns": patterns,
        }
        return self.make_event(
            timestamp=timestamp,
            source=source,
            raw=line,
            message=f"{parts['method']} {path} {status} {parts['bytes']}",
            fields=fields,
            line_number=line_number,
            offset=offset,
            severity=severity,
        )
