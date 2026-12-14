"""Ingestion, checkpoint and fallback tests."""

from __future__ import annotations

import threading

from core.config import load_config
from core.ingest import FileIngestor, detect_format, expand_paths, read_events


def test_read_events_and_offsets(sample_dir):
    events = list(read_events(sample_dir / "auth.log"))
    assert len(events) >= 20
    assert sum(event.format == "auth" for event in events) >= 19
    assert any(event.format == "raw" for event in events)  # CRON line falls back
    offsets = [event.offset for event in events]
    assert offsets == sorted(offsets)
    assert len(set(offsets)) == len(offsets)


def test_empty_and_unparseable_lines(tmp_path):
    empty = tmp_path / "empty.log"
    empty.write_text("", encoding="utf-8")
    assert list(read_events(empty)) == []
    assert detect_format([]) == "raw"

    broken = tmp_path / "broken.log"
    broken.write_text("!!! not a known log format !!!\nsecond ??? line\n", encoding="utf-8")
    events = list(read_events(broken))
    assert len(events) == 2
    assert all(event.format == "raw" for event in events)


def test_checkpoint_tail_and_rotation(tmp_path, storage):
    config = load_config()
    ingestor = FileIngestor(storage, config)
    path = tmp_path / "live.log"
    path.write_text("first line\nsecond line\n", encoding="utf-8")

    initial = ingestor.scan([path])
    assert len(initial) == 2
    assert storage.get_offset(path) == path.stat().st_size

    with path.open("a", encoding="utf-8") as handle:
        handle.write("third line\n")
    tailer = ingestor.tail([path], threading.Event())
    batch = next(tailer)
    assert len(batch) == 1
    assert batch[0].message == "third line"
    assert storage.get_offset(path) == path.stat().st_size

    # Simulate rotation: stored offset is larger than the new file.
    path.write_text("after rotation\n", encoding="utf-8")
    rotated = next(ingestor.tail([path], threading.Event()))
    assert rotated[0].message == "after rotation"


def test_expand_paths_includes_extensionless_syslog(sample_dir):
    files = expand_paths([sample_dir])
    names = {path.name for path in files}
    assert {"auth.log", "access.log", "syslog", "events.json"} <= names
