"""File reading, format detection, byte-offset checkpoints and live tailing."""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

from .config import resolve_path
from .models import Event
from .parsers import BaseParser, get_parser, registered_parsers
from .parsers.base import extract_context_fields
from .parsers.syslog import parse_syslog_timestamp, severity_from_text
from .storage import Storage

logger = logging.getLogger(__name__)

DEFAULT_IGNORE_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".idea",
        ".vscode",
    }
)

_LEADING_TS_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
    r"|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b"
)


class FallbackParser(BaseParser):
    """Graceful catch-all so unparseable lines never stop ingestion."""

    name = "raw"

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event:
        stripped = line.strip()
        timestamp: datetime | None = None
        match = _LEADING_TS_RE.match(stripped)
        if match:
            ts_text = match.group("ts").replace(",", ".")
            timestamp = parse_syslog_timestamp(ts_text)
        fields: dict[str, object] = {"unparsed": True}
        fields.update(extract_context_fields(stripped))
        return self.make_event(
            timestamp=timestamp or datetime.now(),
            source=source,
            raw=line,
            message=stripped,
            fields=fields,
            line_number=line_number,
            offset=offset,
            severity=severity_from_text(stripped, default="INFO"),
        )


def is_binary_file(path: Path, sample_bytes: int = 4096) -> bool:
    """Return True when the initial bytes contain NUL characters."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(sample_bytes)
        return b"\x00" in chunk
    except OSError:
        return True


def file_fingerprint(path: Path) -> str:
    """Hash the first newline-terminated line (<=256B) to detect log rotation."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(256)
    except OSError:
        return ""
    newline = chunk.find(b"\n")
    if newline == -1:
        return ""
    return hashlib.sha256(chunk[: newline + 1]).hexdigest()[:16]


def detect_format(sample_lines: list[str]) -> str:
    """Choose the parser with the best success rate over a small sample."""
    usable = [line for line in sample_lines if line.strip()]
    if not usable:
        return "raw"
    ranked: list[tuple[float, float, str]] = []
    for name, parser_cls in registered_parsers().items():
        score = parser_cls().match_score(usable)
        # Specificity (priority) breaks ties between parsers that both match.
        ranked.append((score, score * 100 + parser_cls.priority, name))
    best_score, _, best_name = max(ranked, key=lambda item: item[1])
    return best_name if best_score >= 0.5 else "raw"


def expand_paths(
    paths: Iterable[Path | str],
    *,
    recursive: bool = False,
    extensions: Iterable[str] = (".log", ".txt", ".json", ".jsonl", ".out", ".csv"),
    ignore_dirs: Iterable[str] = DEFAULT_IGNORE_DIRS,
    skip_binary: bool = True,
    exclude_paths: Iterable[Path] = (),
) -> list[Path]:
    """Expand files/directories into a sorted list of non-binary log files."""
    suffixes = {ext.lower() for ext in extensions}
    ignored_dirs = {name.lower() for name in ignore_dirs}
    excluded = {Path(item).resolve() for item in exclude_paths}
    found: set[Path] = set()

    def _is_excluded(candidate: Path) -> bool:
        resolved = candidate.resolve()
        if resolved in excluded:
            return True
        return any(parent in excluded for parent in resolved.parents)

    def _consider(candidate: Path) -> None:
        if not candidate.is_file():
            return
        if _is_excluded(candidate):
            return
        if suffixes and candidate.suffix and candidate.suffix.lower() not in suffixes:
            return
        if skip_binary and is_binary_file(candidate):
            logger.debug("Skipping binary file: %s", candidate)
            return
        found.add(candidate.resolve())

    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if path.is_file():
            resolved = path.resolve()
            if not (skip_binary and is_binary_file(resolved)):
                found.add(resolved)
        elif path.is_dir():
            if recursive:
                for root, dirs, files in os.walk(path):
                    dirs[:] = [
                        d
                        for d in dirs
                        if d.lower() not in ignored_dirs and not _is_excluded(Path(root) / d)
                    ]
                    for filename in files:
                        _consider(Path(root) / filename)
            else:
                for candidate in path.glob("*"):
                    _consider(candidate)
        else:
            logger.warning("Path does not exist: %s", path)
    return sorted(found)


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace").rstrip("\r\n")


def read_events(
    path: Path,
    *,
    source: str | None = None,
    parser_name: str | None = None,
    from_offset: int = 0,
    sample_lines: int = 20,
    max_line_bytes: int = 65536,
    complete_lines_only: bool = False,
    start_line_number: int = 1,
) -> Iterator[Event]:
    """Read events from a file, tracking byte offsets for each yielded line."""
    file_path = Path(path)
    source_name = source or str(file_path.resolve())
    fallback = FallbackParser()
    with file_path.open("rb") as handle:
        handle.seek(max(0, from_offset))
        if parser_name is None:
            sample = [_decode(handle.readline()) for _ in range(max(1, sample_lines))]
            parser_name = detect_format(sample)
            handle.seek(max(0, from_offset))
        if parser_name == "raw":
            parser: BaseParser = fallback
        else:
            try:
                parser = get_parser(parser_name)
            except KeyError:
                logger.warning("Unknown parser %s for %s; falling back to raw", parser_name, file_path)
                parser = fallback

        line_number = max(1, start_line_number)
        while True:
            raw_line = handle.readline()
            if not raw_line:
                break
            if complete_lines_only and not raw_line.endswith(b"\n"):
                break
            if len(raw_line) > max_line_bytes:
                raw_line = raw_line[:max_line_bytes]
            offset = handle.tell()
            text = _decode(raw_line)
            if not text.strip():
                line_number += 1
                continue
            try:
                event = parser.parse(text, source_name, line_number, offset)
            except Exception:  # a bad line must never stop ingestion
                logger.exception("Parser %s failed on %s line %d", parser.name, file_path, line_number)
                event = None
            if event is None:
                event = fallback.parse(text, source_name, line_number, offset)
            yield event
            line_number += 1


class FileIngestor:
    """Scan and live-tail files while persisting checkpoint offsets."""

    def __init__(self, storage: Storage, config: dict):
        self.storage = storage
        self.config = config
        ingestion = config.get("ingestion", {})
        self.sample_lines = int(ingestion.get("sample_lines", 20))
        self.max_line_bytes = int(ingestion.get("max_line_bytes", 65536))
        self.interval = float(ingestion.get("watch_interval_seconds", 2.0))
        self.extensions = tuple(
            ingestion.get("extensions", [".log", ".txt", ".json", ".jsonl", ".out", ".csv"])
        )
        self.ignore_dirs = tuple(ingestion.get("ignore_dirs", DEFAULT_IGNORE_DIRS))
        self.skip_binary = bool(ingestion.get("skip_binary", True))
        self._format_cache: dict[Path, str] = {}
        self._fingerprints: dict[Path, str] = {}
        self._exclude_paths = self._internal_paths(config)

    @staticmethod
    def _internal_paths(config: dict) -> list[Path]:
        paths: list[Path] = []
        db_val = config.get("app", {}).get("db_path")
        if db_val:
            db_path = resolve_path(str(db_val))
            paths.extend([db_path, db_path.with_suffix(db_path.suffix + "-wal"), db_path.with_suffix(db_path.suffix + "-shm")])
        log_file = config.get("logging", {}).get("file")
        if log_file:
            paths.append(resolve_path(str(log_file)))
        report_dir = config.get("reports", {}).get("output_dir")
        if report_dir:
            paths.append(resolve_path(str(report_dir)))
        return paths

    def files(self, paths: Iterable[Path | str], recursive: bool = False) -> list[Path]:
        return expand_paths(
            paths,
            recursive=recursive,
            extensions=self.extensions,
            ignore_dirs=self.ignore_dirs,
            skip_binary=self.skip_binary,
            exclude_paths=self._exclude_paths,
        )

    def _detect_and_cache_format(self, path: Path) -> str:
        cached = self._format_cache.get(path)
        if cached:
            return cached
        with path.open("rb") as handle:
            sample = [_decode(handle.readline()) for _ in range(max(1, self.sample_lines))]
        detected = detect_format(sample)
        self._format_cache[path] = detected
        return detected

    def _check_rotation(self, path: Path, offset: int, size: int) -> int:
        if offset <= 0:
            return 0
        if size < offset:
            self._format_cache.pop(path, None)
            self._fingerprints.pop(path, None)
            self.storage.set_offset(path, 0)
            return 0
        previous_fp = self._fingerprints.get(path, "")
        current_fp = file_fingerprint(path)
        if previous_fp and current_fp and previous_fp != current_fp:
            logger.info("Detected log rotation via header change for %s", path)
            self._format_cache.pop(path, None)
            self._fingerprints[path] = current_fp
            self.storage.set_offset(path, 0)
            return 0
        return offset

    def scan(
        self,
        paths: Iterable[Path | str],
        recursive: bool = False,
        reset: bool = False,
    ) -> list[Event]:
        """Read new bytes since each checkpoint, or the full file with ``reset``."""
        events: list[Event] = []
        for path in self.files(paths, recursive):
            try:
                size = path.stat().st_size
            except OSError:
                continue
            if reset:
                from_offset = 0
                self._format_cache.pop(path, None)
            else:
                from_offset = self._check_rotation(path, self.storage.get_offset(path), size)
                if size <= from_offset:
                    continue
            try:
                parser_name = self._detect_and_cache_format(path)
                file_events = list(
                    read_events(
                        path,
                        parser_name=parser_name,
                        from_offset=from_offset,
                        sample_lines=self.sample_lines,
                        max_line_bytes=self.max_line_bytes,
                    )
                )
            except OSError:
                logger.exception("Could not read %s", path)
                continue
            events.extend(file_events)
            new_offset = file_events[-1].offset if file_events else size
            fp = file_fingerprint(path)
            if fp:
                self._fingerprints[path] = fp
            self.storage.set_offset(path, max(from_offset, new_offset))
            logger.info("Scanned %s: %d events", path, len(file_events))
        return events

    def tail(
        self,
        paths: Iterable[Path | str],
        stop_event: threading.Event,
        recursive: bool = False,
    ) -> Iterator[list[Event]]:
        """Yield batches of newly appended events until ``stop_event`` is set."""
        while not stop_event.is_set():
            for path in self.files(paths, recursive):
                if stop_event.is_set():
                    break
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                offset = self._check_rotation(path, self.storage.get_offset(path), size)
                if size <= offset:
                    continue
                try:
                    parser_name = self._detect_and_cache_format(path)
                    batch = list(
                        read_events(
                            path,
                            parser_name=parser_name,
                            from_offset=offset,
                            sample_lines=self.sample_lines,
                            max_line_bytes=self.max_line_bytes,
                            complete_lines_only=True,
                        )
                    )
                except OSError:
                    logger.exception("Could not tail %s", path)
                    continue
                if batch:
                    self.storage.set_offset(path, batch[-1].offset)
                    fp = file_fingerprint(path)
                    if fp:
                        self._fingerprints[path] = fp
                    logger.info("Tailed %d new events from %s", len(batch), path)
                    yield batch
            stop_event.wait(self.interval)

    def db_path(self, config: dict) -> Path:
        """Resolve the configured database path (kept here for callers)."""
        return resolve_path(config.get("app", {}).get("db_path", "data/log_analyzer.db"))
