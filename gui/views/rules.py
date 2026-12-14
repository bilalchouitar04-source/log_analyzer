"""Rules view showing the active YAML rules and detector settings."""

from __future__ import annotations

from pathlib import Path
from typing import Any

try:
    from PySide6.QtWidgets import QLabel, QTextBrowser, QVBoxLayout, QWidget

    AVAILABLE = True
except ImportError:  # pragma: no cover
    AVAILABLE = False
    QWidget = object  # type: ignore[misc,assignment]

if AVAILABLE:

    class RulesView(QWidget):  # type: ignore[misc]
        """Read-only view of configured detections; edit YAML to change rules."""

        def __init__(self, rules_path: Path, parent: Any = None):
            super().__init__(parent)
            layout = QVBoxLayout(self)
            self.summary = QLabel()
            self.summary.setWordWrap(True)
            layout.addWidget(self.summary)
            self.text = QTextBrowser()
            self.text.setLineWrapMode(QTextBrowser.NoWrap)
            layout.addWidget(self.text)
            self.set_rules_path(rules_path)

        def set_rules_path(self, path: Path) -> None:
            rules_file = Path(path)
            if rules_file.is_file():
                self.text.setText(rules_file.read_text(encoding="utf-8"))
            else:
                self.text.setText(f"Rules file not found: {rules_file}")

        def set_detector_states(self, config: dict[str, Any]) -> None:
            states = config.get("detectors", {}).get("enabled", {})
            text = ", ".join(
                f"{name}: {'enabled' if enabled else 'disabled'}"
                for name, enabled in states.items()
            )
            self.summary.setText("Detectors — " + text)
