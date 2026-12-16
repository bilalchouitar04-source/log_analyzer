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


def test_expand_paths_skips_ignored_dirs_and_binary_files(tmp_path):
    (tmp_path / ".git" / "objects").mkdir(parents=True)
    (tmp_path / ".git" / "objects" / "ab1234").write_text("git object", encoding="utf-8")
    (tmp_path / ".venv" / "Scripts").mkdir(parents=True)
    (tmp_path / ".venv" / "Scripts" / "activate").write_text("venv", encoding="utf-8")
    (tmp_path / "binary.log").write_bytes(b"\x00\x01\x02binary")
    (tmp_path / "app.log").write_text("hello world\n", encoding="utf-8")
    (tmp_path / "syslog").write_text("Dec 10 09:00:00 h app: ok\n", encoding="utf-8")

    found = expand_paths([tmp_path], recursive=True)
    names = {path.name for path in found}
    assert names == {"app.log", "syslog"}


def test_tail_waits_for_complete_line_and_handles_header_rotation(tmp_path, storage):
    config = load_config()
    ingestor = FileIngestor(storage, config)
    path = tmp_path / "stream.log"
    path.write_text("line one\npartial", encoding="utf-8")

    stop = threading.Event()
    batch1 = next(ingestor.tail([path], stop))
    assert [e.message for e in batch1] == ["line one"]

    with path.open("a", encoding="utf-8") as handle:
        handle.write(" completed\n")
    batch2 = next(ingestor.tail([path], stop))
    assert [e.message for e in batch2] == ["partial completed"]

    # Rotate with a DIFFERENT first line that is LARGER than old offset
    path.write_text("brand new rotated header line\nsecond rotated line\n", encoding="utf-8")
    batch3 = next(ingestor.tail([path], stop))
    assert [e.message for e in batch3] == ["brand new rotated header line", "second rotated line"]
