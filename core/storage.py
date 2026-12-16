"""SQLite persistence for events, incidents, detector baselines and offsets."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta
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
    content_hash TEXT NOT NULL DEFAULT '',
    UNIQUE(source, offset, content_hash)
);
CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_template ON events(event_template);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_format ON events(format);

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
    events TEXT NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    mitre TEXT NOT NULL DEFAULT '[]',
    alert_count INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_time ON incidents(last_seen);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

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

FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
    raw, message, fields, content='events', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
    INSERT INTO events_fts(rowid, raw, message, fields)
    VALUES (new.id, new.raw, new.message, new.fields);
END;
CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
    INSERT INTO events_fts(events_fts, rowid, raw, message, fields)
    VALUES ('delete', old.id, old.raw, old.message, old.fields);
END;
"""


def _raw_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:16]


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
        "mitre": alert.mitre,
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
        mitre=list(data.get("mitre") or []),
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
        "notes": incident.notes,
        "mitre": incident.mitre,
        "alerts": [_alert_dict(item) for item in incident.alerts],
        "events": [_event_dict(item) for item in incident.events],
    }


def _incident_from(row: sqlite3.Row) -> Incident:
    payload = json.loads(row["alerts"] or "[]")
    events_payload = json.loads(row["events"] or "[]")
    keys = set(row.keys())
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
        notes=str(row["notes"]) if "notes" in keys else "",
        mitre=list(json.loads(row["mitre"] or "[]")) if "mitre" in keys else [],
        id=row["id"],
    )


class Storage:
    """Thread-safe SQLite store with WAL mode, migrations, and optional FTS5."""

    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fts_enabled = False
        self._local = threading.local()
        self._conns_lock = threading.Lock()
        self._connections: list[sqlite3.Connection] = []

    def _get_connection(self) -> sqlite3.Connection:
        conn: sqlite3.Connection | None = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path, timeout=15, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = conn
            with self._conns_lock:
                self._connections.append(conn)
        return conn

    def close(self) -> None:
        with self._conns_lock:
            conns = list(self._connections)
            self._connections.clear()
        for conn in conns:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        self._local = threading.local()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = self._get_connection()
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise

    def initialize(self) -> None:
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(SCHEMA)
            self._migrate_columns(connection)
            self._init_fts(connection)

    @staticmethod
    def _migrate_columns(connection: sqlite3.Connection) -> None:
        event_cols = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(events)").fetchall()
        }
        if "content_hash" not in event_cols:
            connection.execute(
                "ALTER TABLE events ADD COLUMN content_hash TEXT NOT NULL DEFAULT ''"
            )
        inc_cols = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
        }
        if "notes" not in inc_cols:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN notes TEXT NOT NULL DEFAULT ''"
            )
        if "mitre" not in inc_cols:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN mitre TEXT NOT NULL DEFAULT '[]'"
            )
        if "alert_count" not in inc_cols:
            connection.execute(
                "ALTER TABLE incidents ADD COLUMN alert_count INTEGER NOT NULL DEFAULT 0"
            )
            for row in connection.execute("SELECT id, alerts FROM incidents").fetchall():
                count = len(json.loads(row["alerts"] or "[]"))
                connection.execute(
                    "UPDATE incidents SET alert_count = ? WHERE id = ?",
                    (count, row["id"]),
                )

    def _init_fts(self, connection: sqlite3.Connection) -> None:
        try:
            existing_fts = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='events_fts'"
            ).fetchone()
            event_count = int(connection.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            if not existing_fts and event_count > 200_000:
                # Avoid creating unpopulated external-content triggers on huge legacy DBs.
                self._fts_enabled = False
                return
            if existing_fts and event_count > 0:
                if event_count > 200_000:
                    has_fts = connection.execute(
                        "SELECT 1 FROM events_fts LIMIT 1"
                    ).fetchone()
                    if has_fts is None:
                        connection.execute("DROP TRIGGER IF EXISTS events_ai")
                        connection.execute("DROP TRIGGER IF EXISTS events_ad")
                        connection.execute("DROP TABLE IF EXISTS events_fts")
                        self._fts_enabled = False
                        return
                else:
                    try:
                        fts_count = int(
                            connection.execute("SELECT COUNT(*) FROM events_fts").fetchone()[0]
                        )
                    except sqlite3.Error:
                        fts_count = -1
                    if fts_count != event_count:
                        connection.executescript(FTS_SCHEMA)
                        connection.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")
                        self._fts_enabled = True
                        return
            connection.executescript(FTS_SCHEMA)
            if not existing_fts and event_count > 0:
                connection.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")
            self._fts_enabled = True
        except sqlite3.Error:
            self._fts_enabled = False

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
                _raw_hash(event.raw),
            )
            for event in events
        ]
        with self.connect() as connection:
            cursor = connection.executemany(
                """INSERT OR IGNORE INTO events
                   (timestamp, source, format, raw, message, event_template,
                    severity, fields, line_number, offset, content_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                rows,
            )
            return max(0, int(cursor.rowcount))

    def _build_event_filters(
        self,
        *,
        source: str | None = None,
        severity: str | None = None,
        format_name: str | None = None,
        search: str | None = None,
        event_template: str | None = None,
        since: datetime | None = None,
    ) -> tuple[str, list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if source:
            clauses.append("source = ?")
            params.append(source)
        if severity:
            clauses.append("severity = ?")
            params.append(severity.upper())
        if format_name:
            clauses.append("format = ?")
            params.append(format_name.lower())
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
        return where, params

    @staticmethod
    def _fts_query(search: str) -> str:
        tokens = [token.replace('"', '""') for token in search.strip().split() if token]
        return " AND ".join(f'"{token}"' for token in tokens)

    def get_events(
        self,
        *,
        source: str | None = None,
        severity: str | None = None,
        format_name: str | None = None,
        search: str | None = None,
        event_template: str | None = None,
        since: datetime | None = None,
        limit: int = 500,
        page_offset: int = 0,
    ) -> list[Event]:
        capped_limit = max(1, min(int(limit), 5000))
        safe_offset = max(0, int(page_offset))

        if search and self._fts_enabled and " " not in search.strip() and search.strip().isalnum():
            fts_expr = self._fts_query(search)
            if fts_expr:
                where, params = self._build_event_filters(
                    source=source,
                    severity=severity,
                    format_name=format_name,
                    event_template=event_template,
                    since=since,
                )
                extra = "AND" if where else "WHERE"
                fts_clause = (
                    f"{where} {extra} events.id IN "
                    "(SELECT rowid FROM events_fts WHERE events_fts MATCH ?)"
                )
                try:
                    with self.connect() as connection:
                        rows = connection.execute(
                            f"""SELECT * FROM events {fts_clause}
                                ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?""",
                            [*params, fts_expr, capped_limit, safe_offset],
                        ).fetchall()
                    if rows:
                        return [self._event_from_row(row) for row in rows]
                except sqlite3.Error:
                    pass

        where, params = self._build_event_filters(
            source=source,
            severity=severity,
            format_name=format_name,
            search=search,
            event_template=event_template,
            since=since,
        )
        params.extend([capped_limit, safe_offset])
        with self.connect() as connection:
            rows = connection.execute(
                f"""SELECT * FROM events {where}
                    ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?""",
                params,
            ).fetchall()
        return [self._event_from_row(row) for row in rows]

    def count_events(
        self,
        *,
        source: str | None = None,
        severity: str | None = None,
        format_name: str | None = None,
        search: str | None = None,
        event_template: str | None = None,
        since: datetime | None = None,
    ) -> int:
        where, params = self._build_event_filters(
            source=source,
            severity=severity,
            format_name=format_name,
            search=search,
            event_template=event_template,
            since=since,
        )
        with self.connect() as connection:
            return int(
                connection.execute(f"SELECT COUNT(*) FROM events {where}", params).fetchone()[0]
            )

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
            incident.notes,
            json.dumps(incident.mitre),
            len(incident.alerts),
        )
        with self.connect() as connection:
            if incident.id is None:
                cursor = connection.execute(
                    """INSERT INTO incidents
                       (title, severity, status, first_seen, last_seen, entities,
                        summary, score, alerts, events, notes, mitre, alert_count)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    values,
                )
                incident.id = int(cursor.lastrowid)
            else:
                connection.execute(
                    """UPDATE incidents SET title=?, severity=?, status=?,
                       first_seen=?, last_seen=?, entities=?, summary=?, score=?,
                       alerts=?, events=?, notes=?, mitre=?, alert_count=? WHERE id=?""",
                    values + (incident.id,),
                )
            return int(incident.id)

    def update_incident_status(self, incident_id: int, status: str) -> None:
        with self.connect() as connection:
            connection.execute(
                "UPDATE incidents SET status = ? WHERE id = ?", (status, incident_id)
            )

    def update_incident(
        self, incident_id: int, *, status: str | None = None, notes: str | None = None
    ) -> None:
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if notes is not None:
            clauses.append("notes = ?")
            params.append(notes)
        if not clauses:
            return
        params.append(incident_id)
        with self.connect() as connection:
            connection.execute(
                f"UPDATE incidents SET {', '.join(clauses)} WHERE id = ?", params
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

    def clear_all(self) -> None:
        """Delete all stored events, incidents, baselines, and checkpoints cleanly."""
        self.close()
        removed = False
        for suffix in ("", "-wal", "-shm"):
            candidate = Path(f"{self.db_path}{suffix}")
            if candidate.exists():
                try:
                    candidate.unlink()
                    removed = True
                except OSError:
                    removed = False
        if not removed:
            with self.connect() as connection:
                connection.execute("DROP TRIGGER IF EXISTS events_ai")
                connection.execute("DROP TRIGGER IF EXISTS events_ad")
                connection.execute("DROP TABLE IF EXISTS events_fts")
                connection.execute("DELETE FROM events")
                connection.execute("DELETE FROM incidents")
                connection.execute("DELETE FROM baselines")
                connection.execute("DELETE FROM offsets")
        self.initialize()

    def delete_source(self, source: str | Path) -> int:
        """Remove all events and offset checkpoint for a given source path."""
        key = str(source)
        with self.connect() as connection:
            before = connection.total_changes
            connection.execute("DELETE FROM events WHERE source = ?", (key,))
            deleted = connection.total_changes - before
            connection.execute("DELETE FROM offsets WHERE source = ?", (key,))
            return deleted

    def list_sources(self) -> list[str]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT DISTINCT source FROM events ORDER BY source"
            ).fetchall()
        return [str(row[0]) for row in rows]

    def severity_breakdown(self) -> dict[str, int]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT severity, COUNT(*) FROM events GROUP BY severity"
            ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

    def format_breakdown(self) -> dict[str, int]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT format, COUNT(*) FROM events GROUP BY format"
            ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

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
            alerts = connection.execute(
                "SELECT COALESCE(SUM(alert_count), 0) FROM incidents"
            ).fetchone()[0]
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
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT alerts FROM incidents ORDER BY last_seen DESC LIMIT 1000"
            ).fetchall()
        for row in rows:
            for alert in json.loads(row["alerts"] or "[]"):
                entity = str(alert.get("entity", "unknown"))
                counts[entity] = counts.get(entity, 0) + 1
        return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]

    def highest_severity(self, severities: list[str]) -> str:
        """Utility used by reports and GUI label formatting."""
        return max(severities, key=severity_rank, default="INFO")
