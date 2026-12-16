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
XSS_RE = re.compile(r"(<\s*script|javascript:|onerror\s*=|onload\s*=|alert\s*\()", re.I)
CMD_INJECTION_RE = re.compile(
    r"(?:;|\||&&|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|bash|sh|powershell)\b",
    re.I,
)
SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|gobuster|dirbuster|nmap|masscan|nuclei|wfuzz|ffuf|zgrab|acunetix)\b",
    re.I,
)


def _parse_web_timestamp(raw_ts: str) -> datetime:
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S"):
        try:
            parsed = datetime.strptime(raw_ts, fmt)
            return parsed.astimezone().replace(tzinfo=None) if parsed.tzinfo else parsed
        except ValueError:
            continue
    return datetime.now()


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
        timestamp = _parse_web_timestamp(parts["ts"])

        path = parts["path"]
        decoded = unquote(path)
        agent = parts.get("agent") or ""
        patterns: list[str] = []
        if SQLI_RE.search(decoded):
            patterns.append("sql_injection")
        if TRAVERSAL_RE.search(decoded):
            patterns.append("path_traversal")
        if XSS_RE.search(decoded):
            patterns.append("xss")
        if CMD_INJECTION_RE.search(decoded):
            patterns.append("cmd_injection")
        if agent and SCANNER_UA_RE.search(agent):
            patterns.append("scanner")

        parsed = urlparse(decoded)
        query = parse_qs(parsed.query, keep_blank_values=True)
        status = int(parts["status"])
        bytes_raw = parts["bytes"]
        bytes_sent = int(bytes_raw) if bytes_raw.isdigit() else 0
        severity = "ERROR" if patterns or status >= 500 else "WARNING" if status >= 400 else "INFO"
        fields: dict[str, object] = {
            "src_ip": parts["ip"],
            "method": parts["method"],
            "path": path,
            "path_decoded": decoded,
            "status": status,
            "bytes": bytes_raw,
            "bytes_sent": bytes_sent,
            "user_agent": agent,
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
