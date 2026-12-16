"""Configuration loading with safe defaults and project-relative path helpers."""

from __future__ import annotations

from copy import deepcopy
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 1,
    "app": {"db_path": "data/log_analyzer.db", "timezone": "local"},
    "ingestion": {
        "sample_lines": 20,
        "watch_interval_seconds": 2.0,
        "max_line_bytes": 65536,
        "extensions": [".log", ".txt", ".json", ".jsonl", ".out", ".csv"],
        "ignore_dirs": [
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
        ],
        "skip_binary": True,
    },
    "enrichment": {
        "geoip_database": "",
        "cache_size": 5000,
        "internal_networks": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"],
        "severity_weights": {"INFO": 0, "NOTICE": 1, "WARNING": 3, "ERROR": 5, "CRITICAL": 8},
    },
    "detectors": {
        "enabled": {"rules": True, "statistical": True, "ml": True},
        "rules_file": "rules/default_rules.yaml",
        "correlation_window_seconds": 600,
        "alert_repeat_seconds": 600,
        "statistical": {
            "warmup_events": 40,
            "min_samples": 8,
            "bucket_seconds": 60,
            "zscore_threshold": 3.0,
        },
        "ml": {
            "warmup_events": 50,
            "min_samples": 40,
            "max_samples": 1000,
            "fit_interval": 20,
            "contamination": 0.02,
            "score_threshold": -0.35,
        },
    },
    "alerts": {
        "enabled": False,
        "auto_dispatch": False,
        "cooldown_seconds": 900,
        "per_entity_cooldown_seconds": 1800,
        "per_pair_cooldown_seconds": 900,
        "allow_severity_escalation": True,
        "email": {
            "enabled": False,
            "smtp_host": "",
            "smtp_port": 587,
            "use_tls": True,
            "username": "",
            "password": "",
            "sender": "",
            "recipients": [],
        },
        "telegram": {
            "enabled": False,
            "bot_token": "",
            "chat_id": "",
            "timeout_seconds": 10,
        },
        "webhook": {
            "enabled": False,
            "url": "",
            "format": "generic",
            "timeout_seconds": 10,
        },
    },
    "reports": {
        "output_dir": "reports_output",
        "include_events": 25,
        "title": "Intelligent Log Analysis Report",
        "pdf": False,
    },
    "logging": {"level": "INFO", "file": "logs/app.log"},
}


def project_root() -> Path:
    """Return the install root (the parent of the ``core`` package)."""
    return Path(__file__).resolve().parents[1]


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``override`` into a copy of ``base``."""
    result = deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = deepcopy(value)
    return result


def _read_yaml(path: Path) -> dict[str, Any]:
    """Read a YAML mapping from ``path``."""
    with path.open("r", encoding="utf-8") as handle:
        loaded = yaml.safe_load(handle) or {}
    if not isinstance(loaded, dict):
        raise ValueError(f"Config root must be a mapping: {path}")
    return loaded


def load_config(path: Path | None = None, use_local: bool = True) -> dict[str, Any]:
    """Load config with defaults, then apply the ignored local secrets overlay.

    ``config.local.yaml`` lives beside the main config and is never committed.
    """
    target = Path(path) if path is not None else project_root() / "config.yaml"
    result = deep_merge(DEFAULT_CONFIG, _read_yaml(target)) if target.exists() else deepcopy(DEFAULT_CONFIG)
    if use_local:
        local = target.with_name("config.local.yaml")
        if local.exists() and local.resolve() != target.resolve():
            result = deep_merge(result, _read_yaml(local))
    return result


def resolve_path(value: str | Path, base: Path | None = None) -> Path:
    """Resolve a config path relative to the project root when not absolute."""
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    return (base or project_root()) / path
