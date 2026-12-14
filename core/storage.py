"""SQLite persistence for events, incidents, detector baselines and offsets."""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator

from .models import Alert, Event, Incident, severity_rank

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    source TEXT NOT NULL,
    format TEXT NOT NULL,
    raw TEXT NOT NULL,
    message TEXT NOT NULL,
    event_template TEXT NOT NULL,
    severity TEXT NOT NULL,
    fields TEXT NOT NULL,
    line_number INTEGER NOT NULL DEFAULT 0,
    offset INTEGER NOT NULL DEFAULT 0,
    UNIQUE(source, offset)
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_template ON events(event_template);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    entities TEXT NOT NULL,
    summary TEXT NOT NULL,
    score REAL NOT NULL,
    alerts TEXT NOT NULL,
    events TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(last_seen);

CREATE TABLE IF NOT EXISTS baselines (
    name TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    updated TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS offsets (
    source TEXT PRIMARY KEY,
    offset INTEGER NOT NULL,
    updated TEXT NOT NULL
);
"""


def _event_dict(event: Event) -> dict[str, Any]:
    return {
        "timestamp": event.timestamp.isoformat(),
        "source": event.source,
        "format": event.format,
        "raw": event.raw,
        "message": event.message,
        "event_template": event.event_template,
        "severity": event.severity,
        "fields": event.fields,
        "line_number": event.line_number,
        "offset": event.offset,
        "id": event.id,
    }


def _event_from(data: dict[str, Any]) -> Event:
    timestamp = data.get("timestamp", "")
    try:
        parsed = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError):
        parsed = datetime.now()
    return Event(
        timestamp=parsed,
        source=str(data.get("source", "")),
        format=str(data.get("format", "")),
        raw=str(data.get("raw", "")),
        message=str(data.get("message", "")),
        event_template=str(data.get("event_template", "")),
        severity=str(data.get("severity", "INFO")),
        fields=dict(data.get("fields") or {}),
        line_number=int(data.get("line_number", 0)),
        offset=int(data.get("offset", 0)),
        id=data.get("id"),
    )


def _alert_dict(alert: Alert) -> dict[str, Any]:
    return {
        "rule_id": alert.rule_id,
        "name": alert.name,
        "severity": alert.severity,
        "entity": alert.entity,
        "description": alert.description,
        "score": alert.score,
        "tags": alert.tags,
        "timestamp": (alert.timestamp or alert.event.timestamp).isoformat(),
        "event": _event_dict(alert.event),
    }


def _alert_from(data: dict[str, Any]) -> Alert:
    event = _event_from(dict(data.get("event") or {}))
    timestamp = data.get("timestamp")
    if timestamp:
        try:
            event_ts = datetime.fromisoformat(str(timestamp))
        except ValueError:
            event_ts = event.timestamp
    else:
        event_ts = event.timestamp
    return Alert(
        rule_id=str(data.get("rule_id", "")),
        name=str(data.get("name", "")),
        severity=str(data.get("severity", "INFO")),
        event=event,
        entity=str(data.get("entity", "unknown")),
        description=str(data.get("description", "")),
        score=float(data.get("score", 1.0)),
        tags=list(data.get("tags") or []),
        timestamp=event_ts,
    )


def _incident_dict(incident: Incident) -> dict[str, Any]:
    return {
        "title": incident.title,
        "severity": incident.severity,
        "status": incident.status,
        "first_seen": incident.first_seen.isoformat(),
        "last_seen": incident.last_seen.isoformat(),
        "entities": incident.entities,
        "summary": incident.summary,
        "score": incident.score,
        "alerts": [_alert_dict(item) for item in incident.alerts],
        "events": [_event_dict(item) for item in incident.events],
    }


def _incident_from(row: sqlite3.Row) -> Incident:
    payload = json.loads(row["alerts"] or "[]")
    events_payload = json.loads(row["events"] or "[]")
    try:
        first_seen = datetime.fromisoformat(row["first_seen"])
        last_seen = datetime.fromisoformat(row["last_seen"])
    except ValueError:
        first_seen = last_seen = datetime.now()
    return Incident(
        title=row["title"],
        severity=row["severity"],
        alerts=[_alert_from(item) for item in payload],
        first_seen=first_seen,
        last_seen=last_seen,
        entities=list(json.loads(row["entities"] or "[]")),
        events=[_event_from(item) for item in events_payload],
        summary=row["summary"],
        score=float(row["score"]),
        status=row["status"],
        id=row["id"],
    )


class Storage:
    """Thread-safe-per-call SQLite store; each operation opens its own connection."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.db_path, timeout=15)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)

    def save_events(self, events: list[Event]) -> int:
        """Insert events idempotently; return the number of newly inserted rows."""
        if not events:
            return 0
        rows = [
            (
                event.timestamp.isoformat(),
                event.source,
                event.format,
                event.raw,
                event.message,
                event.event_template,
                event.severity,
                json.dumps(event.fields, default=str),
                event.line_number,
                event.offset,
            )
            for event in events
        ]
        with self.connect() as connection:
            before = connection.total_changes
            connection.executemany(
                """INSERT OR IGNORE INTO events
                   (timestamp, source, format, raw, message, event_template,
                    severity, fields, line_number, offset)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            return connection.total_changes - before

    def get_events(
        self,
        *,
        source: str | None = None,
        severity: str | None = None,
        search: str | None = None,
        event_template: str | None = None,
        since: datetime | None = None,
        limit: int = 500,
    ) -> list[Event]:
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if event_template:
            clauses.append("event_template LIKE ?")
            params.append(f"%{event_template}%")
        if since:
            clauses.append("timestamp >= ?")
            params.append(since.isoformat())
        if search:
            clauses.append("(raw LIKE ? OR message LIKE ? OR fields LIKE ?)")
            needle = f"%{search}%"
            params.extend([needle, needle, needle])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, min(int(limit), 5000)))
        with self.connect() as connection:
            rows = connection.execute(
                f"""SELECT * FROM events {where}
                    ORDER BY timestamp DESC, id DESC LIMIT ?""",
                params,
            ).fetchall()
        return [self._event_from_row(row) for row in rows]

    @staticmethod
    def _event_from_row(row: sqlite3.Row) -> Event:
        try:
            fields = json.loads(row["fields"] or "{}")
        except json.JSONDecodeError:
            fields = {}
        try:
            timestamp = datetime.fromisoformat(row["timestamp"])
        except ValueError:
            timestamp = datetime.now()
        return Event(
            timestamp=timestamp,
            source=row["source"],
            format=row["format"],
            raw=row["raw"],
            message=row["message"],
            event_template=row["event_template"],
            severity=row["severity"],
            fields=fields,
            line_number=row["line_number"],
            offset=row["offset"],
            id=row["id"],
        )

    def save_incident(self, incident: Incident) -> int:
        payload = _incident_dict(incident)
        values = (
            incident.title,
            incident.severity,
            incident.status,
            incident.first_seen.isoformat(),
            incident.last_seen.isoformat(),
            json.dumps(incident.entities),
            incident.summary,
            incident.score,
            json.dumps(payload["alerts"], default=str),
            json.dumps(payload["events"], default=str),
        )
        with self.connect() as connection:
            if incident.id is None:
                cursor = connection.execute(
                    """INSERT INTO incidents
                       (title, severity, status, first_seen, last_seen, entities,
                        summary, score, alerts, events)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    values,
                )
                incident.id = int(cursor.lastrowid)
            else:
                connection.execute(
                    """UPDATE incidents SET title=?, severity=?, status=?,
                       first_seen=?, last_seen=?, entities=?, summary=?, score=?,
                       alerts=?, events=? WHERE id=?""",
                    values + (incident.id,),
                )
            return int(incident.id)

    def update_incident_status(self, incident_id: int, status: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id)
            )

    def get_incidents(
        self, *, status: str | None = None, limit: int = 200
    ) -> list[Incident]:
        params: list[Any] = []
        where = ""
        if status:
            where = "WHERE status = ?"
            params.append(status)
        params.append(max(1, min(int(limit), 2000)))
        with self.connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM incidents {where} ORDER BY last_seen DESC LIMIT ?", params
            ).fetchall()
        return [_incident_from(row) for row in rows]

    def get_incident(self, incident_id: int) -> Incident | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return _incident_from(row) if row else None

    def get_baseline(self, name: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT state FROM baselines WHERE name = ?", (name,)
            ).fetchone()
        return json.loads(row["state"]) if row else None

    def set_baseline(self, name: str, state: dict[str, Any]) -> None:
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO baselines (name, state, updated) VALUES (?, ?, ?)
                   ON CONFLICT(name) DO UPDATE SET state = excluded.state,
                   updated = excluded.updated""",
                (name, json.dumps(state, default=str), datetime.now().isoformat()),
            )

    def get_offset(self, source: str | Path) -> int:
        with self.connect() as connection:
            row = connection.execute(
                "SELECT offset FROM offsets WHERE source = ?", (str(source),)
            ).fetchone()
        return int(row["offset"]) if row else 0

    def set_offset(self, source: str | Path, offset: int) -> None:
        with self.connect() as connection:
            connection.execute(
                """INSERT INTO offsets (source, offset, updated) VALUES (?, ?, ?)
                   ON CONFLICT(source) DO UPDATE SET offset = excluded.offset,
                   updated = excluded.updated""",
                (str(source), max(0, int(offset)), datetime.now().isoformat()),
            )

    def metrics(self) -> dict[str, int]:
        """Dashboard counts computed from stored data."""
        with self.connect() as connection:
            events = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            incidents = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            open_incidents = connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE status = 'open'"
            ).fetchone()[0]
            critical = connection.execute(
                "SELECT COUNT(*) FROM incidents WHERE severity = 'CRITICAL'"
            ).fetchone()[0]
            sources = connection.execute(
                "SELECT COUNT(DISTINCT source) FROM events"
            ).fetchone()[0]
            alerts = sum(
                len(json.loads(row[0] or "[]"))
                for row in connection.execute("SELECT alerts FROM incidents").fetchall()
            )
        return {
            "events": int(events),
            "incidents": int(incidents),
            "open_incidents": int(open_incidents),
            "critical_incidents": int(critical),
            "sources": int(sources),
            "alerts": int(alerts),
        }

    def top_entities(self, limit: int = 5) -> list[tuple[str, int]]:
        """Count alert entities across stored incidents."""
        counts: dict[str, int] = {}
        for incident in self.get_incidents(limit=1000):
            for alert in incident.alerts:
                counts[alert.entity] = counts.get(alert.entity, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]

    def highest_severity(self, severities: list[str]) -> str:
        """Utility used by reports and GUI label formatting."""
        return max(severities, key=severity_rank, default="INFO")
