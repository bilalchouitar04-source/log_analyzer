"""Shared pytest fixtures."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.config import load_config  # noqa: E402
from core.ingest import expand_paths, read_events  # noqa: E402
from core.models import Event  # noqa: E402
from core.storage import Storage  # noqa: E402

SAMPLES = Path(__file__).resolve().parent / "sample_logs"


@pytest.fixture
def sample_dir() -> Path:
    return SAMPLES


@pytest.fixture
def config() -> dict:
    return load_config(ROOT / "config.yaml")


@pytest.fixture
def storage(tmp_path: Path) -> Storage:
    store = Storage(tmp_path / "test.db")
    store.initialize()
    return store


@pytest.fixture
def all_events(sample_dir: Path) -> list[Event]:
    events: list[Event] = []
    for path in expand_paths([sample_dir]):
        events.extend(read_events(path))
    return events
