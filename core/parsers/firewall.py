"""Firewall log parser (Linux UFW / iptables / netfilter key-value syslog lines)."""

from __future__ import annotations

import re

from ..models import Event
from .base import BaseParser, register_parser
from .syslog import split_prefix

FW_MARKER_RE = re.compile(r"\[(?:UFW\s+(?P<ufw_action>[A-Z]+)|IPTABLES[^\]]*)\]", re.I)
KV_RE = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|IN|OUT|ACTION)=([^\s\]]+)")


@register_parser
class FirewallParser(BaseParser):
    name = "firewall"
    priority = 25

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        stripped = line.strip()
        if not stripped:
            return None
        pairs = dict(KV_RE.findall(stripped))
        if "SRC" not in pairs or "DST" not in pairs:
            return None
        timestamp, host, process, pid, message = split_prefix(stripped)
        marker = FW_MARKER_RE.search(stripped)
        action = (
            marker.group("ufw_action")
            if marker and marker.group("ufw_action")
            else pairs.get("ACTION", "")
        ).upper()
        if not action:
            upper = stripped.upper()
            for candidate in ("BLOCK", "DROP", "DENY", "REJECT", "ALLOW", "ACCEPT"):
                if candidate in upper:
                    action = candidate
                    break
        action = action or "LOG"
        severity = "WARNING" if action in {"BLOCK", "DROP", "DENY", "REJECT"} else "INFO"

        fields: dict[str, object] = {
            "host": host,
            "process": process,
            "pid": pid,
            "src_ip": pairs.get("SRC", ""),
            "dst_ip": pairs.get("DST", ""),
            "protocol": pairs.get("PROTO", ""),
            "src_port": pairs.get("SPT", ""),
            "dst_port": pairs.get("DPT", ""),
            "in_iface": pairs.get("IN", ""),
            "out_iface": pairs.get("OUT", ""),
            "action": action,
        }
        template = (
            f"FIREWALL {action} PROTO={fields['protocol'] or '*'} "
            f"SRC=<IP> DST=<IP> DPT={fields['dst_port'] or '*'}"
        )
        return self.make_event(
            timestamp=timestamp,
            source=source,
            raw=line,
            message=message,
            fields=fields,
            line_number=line_number,
            offset=offset,
            severity=severity,
            template_message=template,
        )
