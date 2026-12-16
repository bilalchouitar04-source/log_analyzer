"""SSH/sudo authentication log parser (syslog-style auth.log lines)."""

from __future__ import annotations

import re

from ..models import Event
from .base import BaseParser, register_parser
from .syslog import split_prefix

FAIL_PASSWORD = re.compile(
    r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from "
    r"(?P<ip>\S+) port (?P<port>\d+)"
)
FAIL_PUBLICKEY = re.compile(
    r"Failed publickey for (?P<invalid>invalid user )?(?P<user>\S+) from "
    r"(?P<ip>\S+) port (?P<port>\d+)"
)
ACCEPT = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
INVALID_USER = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
AUTH_FAILURE = re.compile(
    r"authentication failure;.*?rhost=(?P<ip>\S+)\s+user=(?P<user>\S+)"
)
MAX_AUTH = re.compile(
    r"maximum authentication attempts exceeded for (?:invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+)"
)
DISCONNECT_AUTH = re.compile(
    r"(?:Connection closed|Disconnecting) by (?:authenticating|invalid) user "
    r"(?P<user>\S+) (?P<ip>\S+)(?: port (?P<port>\d+))?"
)
USER_MGMT = re.compile(
    r"(?:new user: name=(?P<user>[^,\s]+)|add '(?P<added_user>[^']+)' to group '(?P<group>[^']+)')"
)
SUDO = re.compile(
    r"^(?:sudo:\s*)?(?P<user>\S+)\s*:\s*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>\S+)\s*;\s*"
    r"USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<command>.*)$"
)
SUDO_FAIL = re.compile(
    r"^(?:sudo:\s*)?(?P<user>\S+)\s*:\s*(?P<attempts>\d+)\s+incorrect password attempts.*?"
    r"USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<command>.*)$"
)
USER_TEMPLATE = re.compile(r"(for )(?:invalid user )?(\S+)( from )")


@register_parser
class AuthParser(BaseParser):
    name = "auth"
    priority = 30

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event | None:
        timestamp, host, process, pid, message = split_prefix(line)
        base_fields: dict[str, object] = {
            "host": host,
            "process": process,
            "pid": pid,
        }

        for pattern, method, severity in (
            (FAIL_PASSWORD, "password", "WARNING"),
            (FAIL_PUBLICKEY, "publickey", "WARNING"),
            (ACCEPT, "accepted", "NOTICE"),
        ):
            match = pattern.search(message)
            if match:
                parts = match.groupdict()
                fields = {
                    **base_fields,
                    "src_ip": parts.get("ip", ""),
                    "user": parts.get("user", ""),
                    "port": parts.get("port", ""),
                    "auth_method": method if method != "accepted" else parts.get("method", "password"),
                    "invalid_user": bool(parts.get("invalid")),
                    "dst_host": host,
                }
                return self.make_event(
                    timestamp=timestamp,
                    source=source,
                    raw=line,
                    message=message,
                    fields=fields,
                    line_number=line_number,
                    offset=offset,
                    severity=severity,
                    template_message=USER_TEMPLATE.sub(r"\1<USER>\3", message),
                )

        for pattern, label, severity in (
            (INVALID_USER, "invalid_user", "WARNING"),
            (AUTH_FAILURE, "auth_failure", "WARNING"),
            (MAX_AUTH, "max_auth_attempts", "ERROR"),
            (DISCONNECT_AUTH, "auth_disconnect", "WARNING"),
        ):
            match = pattern.search(message)
            if match:
                parts = match.groupdict()
                fields = {
                    **base_fields,
                    "src_ip": parts.get("ip", ""),
                    "user": parts.get("user", ""),
                    "port": parts.get("port", "") or "",
                    "auth_method": label,
                    "dst_host": host,
                }
                return self.make_event(
                    timestamp=timestamp,
                    source=source,
                    raw=line,
                    message=message,
                    fields=fields,
                    line_number=line_number,
                    offset=offset,
                    severity=severity,
                    template_message=USER_TEMPLATE.sub(r"\1<USER>\3", message),
                )

        sudo_fail = SUDO_FAIL.search(message)
        if sudo_fail:
            parts = sudo_fail.groupdict()
            fields = {
                **base_fields,
                "user": parts["user"],
                "target_user": parts["target"],
                "command": parts["command"].strip(),
                "sudo_failed": True,
                "attempts": int(parts["attempts"]),
                "src_ip": "",
            }
            return self.make_event(
                timestamp=timestamp,
                source=source,
                raw=line,
                message=message,
                fields=fields,
                line_number=line_number,
                offset=offset,
                severity="ERROR",
                template_message=f"sudo: <USER> : <NUM> incorrect password attempts ; USER={parts['target']}",
            )

        sudo = SUDO.search(message)
        if sudo:
            parts = sudo.groupdict()
            fields = {
                **base_fields,
                "user": parts["user"],
                "target_user": parts["target"],
                "tty": parts["tty"],
                "pwd": parts["pwd"],
                "command": parts["command"].strip(),
                "sudo_failed": "incorrect password" in message.lower() or "authentication failure" in message.lower(),
                "src_ip": "",
            }
            return self.make_event(
                timestamp=timestamp,
                source=source,
                raw=line,
                message=message,
                fields=fields,
                line_number=line_number,
                offset=offset,
                severity="WARNING",
                template_message=f"sudo: <USER> : TTY=<NUM> ; USER={parts['target']} ; COMMAND={parts['command'].strip()}",
            )

        user_mgmt = USER_MGMT.search(message)
        if user_mgmt or process in {"useradd", "usermod", "adduser", "groupadd"}:
            parts = user_mgmt.groupdict() if user_mgmt else {}
            target_user = parts.get("user") or parts.get("added_user") or ""
            fields = {
                **base_fields,
                "user": target_user,
                "group": parts.get("group") or "",
                "privilege_change": True,
            }
            return self.make_event(
                timestamp=timestamp,
                source=source,
                raw=line,
                message=message,
                fields=fields,
                line_number=line_number,
                offset=offset,
                severity="WARNING" if parts.get("group") in {"sudo", "wheel", "admin", "root"} or "new user" in message else "NOTICE",
            )

        if process in {"sshd", "sudo", "login", "su"} or "session opened" in message:
            session = re.search(r"for user (?P<user>\S+)", message)
            return self.make_event(
                timestamp=timestamp,
                source=source,
                raw=line,
                message=message,
                fields={**base_fields, "user": session.group("user") if session else ""},
                line_number=line_number,
                offset=offset,
                severity="INFO",
            )
        return None
