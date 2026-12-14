"""Config overlay and repository-safety tests."""

from __future__ import annotations

from pathlib import Path

from core.config import load_config

ROOT = Path(__file__).resolve().parents[1]


def test_local_overlay_merges_without_losing_defaults(tmp_path: Path):
    (tmp_path / "config.yaml").write_text(
        "detectors:\n  enabled:\n    rules: false\n", encoding="utf-8"
    )
    (tmp_path / "config.local.yaml").write_text(
        "alerts:\n  enabled: true\n  telegram:\n    bot_token: local-secret\n",
        encoding="utf-8",
    )
    config = load_config(tmp_path / "config.yaml")
    assert config["detectors"]["enabled"]["rules"] is False
    assert config["detectors"]["enabled"]["ml"] is True
    assert config["alerts"]["enabled"] is True
    assert config["alerts"]["telegram"]["bot_token"] == "local-secret"

    without_overlay = load_config(tmp_path / "config.yaml", use_local=False)
    assert without_overlay["alerts"]["enabled"] is False
    assert without_overlay["alerts"]["telegram"]["bot_token"] == ""


def test_gitignore_protects_secrets_and_generated_files():
    ignored = (ROOT / ".gitignore").read_text(encoding="utf-8")
    for entry in (
        ".venv/",
        "config.local.yaml",
        "secrets.yaml",
        "data/",
        "*.db",
        "reports_output/",
        "*.mmdb",
        "__pycache__/",
    ):
        assert entry in ignored
