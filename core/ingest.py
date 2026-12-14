"""File reading, format detection, byte-offset checkpoints and live tailing."""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from pathlib import Path
from typing import Iterable, Iterator

from .config import resolve_path
from .models import Event
from .storage import Storage
from .parsers import BaseParser, get_parser, registered_parsers

logger = logging.getLogger(__name__)


class FallbackParser(BaseParser):
    """Graceful catch-all so unparseable lines never stop ingestion."""

    name = "raw"

    def parse(
        self, line: str, source: str, line_number: int = 0, offset: int = 0
    ) -> Event:
        return self.make_event(
            timestamp=datetime.now(),
            source=source,
            raw=line,
            message=line.strip(),
            fields={"unparsed": True},
            line_number=line_number,
            offset=offset,
            severity="INFO",
        )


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
    extensions: Iterable[str] = (".log", ".txt", ".json", ".jsonl", ".out"),
) -> list[Path]:
    """Expand files/directories into a sorted list of log files."""
    suffixes = {ext.lower() for ext in extensions}
    found: set[Path] = set()
    for raw_path in paths:
        path = Path(raw_path).expanduser()
        if path.is_file():
            found.add(path.resolve())
        elif path.is_dir():
            candidates = path.rglob("*") if recursive else path.glob("*")
            for candidate in candidates:
                if candidate.is_file() and (
                    not suffixes
                    or not candidate.suffix
                    or candidate.suffix.lower() in suffixes
                ):
                    found.add(candidate.resolve())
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
        try:
            parser = get_parser(parser_name)
        except KeyError:
            logger.warning("Unknown parser %s for %s; falling back to raw", parser_name, file_path)
            parser = fallback
        for line_number, raw_line in enumerate(handle, start=1):
            if len(raw_line) > max_line_bytes:
                raw_line = raw_line[:max_line_bytes]
            offset = handle.tell()
            text = _decode(raw_line)
            if not text.strip():
                continue
            try:
                event = parser.parse(text, source_name, line_number, offset)
            except Exception:  # a bad line must never stop ingestion
                logger.exception("Parser %s failed on %s line %d", parser.name, file_path, line_number)
                event = None
            if event is None:
                event = fallback.parse(text, source_name, line_number, offset)
            yield event


class FileIngestor:
    """Scan and live-tail files while persisting checkpoint offsets."""

    def __init__(self, storage: Storage, config: dict):
        self.storage = storage
        self.config = config
        ingestion = config.get("ingestion", {})
        self.sample_lines = int(ingestion.get("sample_lines", 20))
        self.max_line_bytes = int(ingestion.get("max_line_bytes", 65536))
        self.interval = float(ingestion.get("watch_interval_seconds", 2.0))
        self.extensions = tuple(ingestion.get("extensions", [".log", ".txt", ".json", ".jsonl", ".out"]))

    def files(self, paths: Iterable[Path | str], recursive: bool = False) -> list[Path]:
        return expand_paths(paths, recursive=recursive, extensions=self.extensions)

    def scan(
        self,
        paths: Iterable[Path | str],
        recursive: bool = False,
        reset: bool = False,
    ) -> list[Event]:
        """Read new bytes since each checkpoint, or the full file with ``reset``."""
        events: list[Event] = []
        for path in self.files(paths, recursive):
            from_offset = 0 if reset else self.storage.get_offset(path)
            try:
                file_events = list(
                    read_events(
                        path,
                        from_offset=from_offset,
                        sample_lines=self.sample_lines,
                        max_line_bytes=self.max_line_bytes,
                    )
                )
            except OSError:
                logger.exception("Could not read %s", path)
                continue
            events.extend(file_events)
            self.storage.set_offset(path, path.stat().st_size)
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
                try:
                    size = path.stat().st_size
                except OSError:
                    continue
                offset = self.storage.get_offset(path)
                if size < offset:  # file rotated or truncated
                    offset = 0
                    self.storage.set_offset(path, 0)
                if size <= offset:
                    continue
                try:
                    batch = list(
                        read_events(
                            path,
                            from_offset=offset,
                            sample_lines=self.sample_lines,
                            max_line_bytes=self.max_line_bytes,
                        )
                    )
                except OSError:
                    logger.exception("Could not tail %s", path)
                    continue
                self.storage.set_offset(path, size)
                if batch:
                    logger.info("Tailed %d new events from %s", len(batch), path)
                    yield batch
            stop_event.wait(self.interval)

    def db_path(self, config: dict) -> Path:
        """Resolve the configured database path (kept here for callers)."""
        return resolve_path(config.get("app", {}).get("db_path", "data/log_analyzer.db"))
