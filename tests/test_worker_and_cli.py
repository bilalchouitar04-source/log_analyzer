"""WorkerBackend (including non-blocking watch/auto-dispatch) and CLI tests."""

from __future__ import annotations

import time

import cli
from core.config import load_config
from core.storage import Storage
from gui.worker import WorkerBackend


def test_worker_backend_scan_triage_clear_and_nonblocking_watch(tmp_path, sample_dir):
    cfg = load_config(use_local=False)
    cfg["reports"]["output_dir"] = str(tmp_path / "reports")
    cfg["ingestion"]["watch_interval_seconds"] = 0.05
    db_path = tmp_path / "worker.db"
    storage = Storage(db_path)
    storage.initialize()

    seen: list[tuple[str, object]] = []
    backend = WorkerBackend(storage, cfg, callback=lambda ch, val: seen.append((ch, val)))
    try:
        backend._execute("scan", {"paths": [str(sample_dir)], "recursive": True, "reset": True})
        assert storage.metrics()["events"] == 46
        assert storage.metrics()["incidents"] >= 5

        incidents = storage.get_incidents()
        inc_id = incidents[0].id
        assert inc_id is not None
        backend._execute(
            "set_status",
            {"incident_id": inc_id, "status": "investigating", "notes": "Triaged"},
        )
        updated = storage.get_incident(inc_id)
        assert updated is not None and updated.status == "investigating"
        assert updated.notes == "Triaged"

        # Watch runs in a background thread and does NOT block refresh()
        watch_file = tmp_path / "live.log"
        watch_file.write_text("initial line\n", encoding="utf-8")
        backend.submit("watch", paths=[str(watch_file)], recursive=False)
        assert backend.is_watching()
        backend._execute("refresh", {"limit": 10})
        backend.stop_watch()
        time.sleep(0.15)
        assert not backend.is_watching()

        backend._execute("clear_db", {})
        assert storage.metrics()["events"] == 0
    finally:
        backend.close()


def test_cli_scan_status_report_and_reset(tmp_path, sample_dir, capsys):
    db_path = tmp_path / "cli.db"
    rc = cli.main(["--db", str(db_path), "--quiet", "scan", str(sample_dir), "-r", "--reset"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Scanned 46 events" in out

    rc_status = cli.main(["--db", str(db_path), "--quiet", "status"])
    assert rc_status == 0
    status_out = capsys.readouterr().out
    assert "Events: 46" in status_out

    rc_reset = cli.main(["--db", str(db_path), "--quiet", "reset-db", "--yes"])
    assert rc_reset == 0
    assert "Database cleared." in capsys.readouterr().out
