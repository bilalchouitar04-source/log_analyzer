"""Rules view with rule table, live YAML editor, and reload action."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

try:
    from PySide6.QtCore import Signal
    from PySide6.QtWidgets import (
        QAbstractItemView,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QMessageBox,
        QPlainTextEdit,
        QPushButton,
        QSplitter,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )

    AVAILABLE = True
except ImportError:  # pragma: no cover
    AVAILABLE = False
    QWidget = object  # type: ignore[misc,assignment]
    Signal = None  # type: ignore[assignment]

if AVAILABLE:

    class RulesView(QWidget):  # type: ignore[misc]
        """Displays structured rules alongside an editable YAML view with live reload."""

        rulesReloaded = Signal()

        def __init__(self, rules_path: Path, parent: Any = None):
            super().__init__(parent)
            self._rules_path = Path(rules_path)
            layout = QVBoxLayout(self)

            top_bar = QHBoxLayout()
            self.summary = QLabel()
            self.summary.setWordWrap(True)
            top_bar.addWidget(self.summary, 1)
            reload_btn = QPushButton("Reload from disk")
            save_btn = QPushButton("Save YAML & reload")
            reload_btn.clicked.connect(lambda: self.set_rules_path(self._rules_path))
            save_btn.clicked.connect(self._save_and_reload)
            top_bar.addWidget(reload_btn)
            top_bar.addWidget(save_btn)
            layout.addLayout(top_bar)

            splitter = QSplitter()
            self.table = QTableWidget(0, 6)
            self.table.setHorizontalHeaderLabels(
                ["ID", "Name", "Type", "Severity", "MITRE", "Enabled"]
            )
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.table.verticalHeader().setVisible(False)
            splitter.addWidget(self.table)

            self.text = QPlainTextEdit()
            self.text.setLineWrapMode(QPlainTextEdit.NoWrap)
            splitter.addWidget(self.text)
            splitter.setStretchFactor(0, 1)
            splitter.setStretchFactor(1, 1)
            layout.addWidget(splitter)

            self.set_rules_path(self._rules_path)

        def set_rules_path(self, path: Path) -> None:
            self._rules_path = Path(path)
            if self._rules_path.is_file():
                content = self._rules_path.read_text(encoding="utf-8")
                self.text.setPlainText(content)
                self._populate_table(content)
            else:
                self.text.setPlainText(f"Rules file not found: {self._rules_path}")
                self.table.setRowCount(0)

        def _populate_table(self, content: str) -> None:
            try:
                payload = yaml.safe_load(content) or {}
                rules = payload.get("rules", []) or []
            except yaml.YAMLError:
                rules = []
            self.table.setRowCount(len(rules))
            for row, rule in enumerate(rules):
                values = (
                    str(rule.get("id", "")),
                    str(rule.get("name", "")),
                    str(rule.get("type", "single")),
                    str(rule.get("severity", "WARNING")),
                    ", ".join(str(m) for m in (rule.get("mitre") or [])),
                    "yes" if rule.get("enabled", True) else "no",
                )
                for col, val in enumerate(values):
                    self.table.setItem(row, col, QTableWidgetItem(val))

        def _save_and_reload(self) -> None:
            raw = self.text.toPlainText()
            try:
                parsed = yaml.safe_load(raw)
                if not isinstance(parsed, dict) or "rules" not in parsed:
                    raise ValueError("YAML must be a mapping containing a 'rules' list.")
            except Exception as exc:
                QMessageBox.warning(self, "Invalid YAML", str(exc))
                return
            self._rules_path.write_text(raw, encoding="utf-8")
            self._populate_table(raw)
            self.rulesReloaded.emit()

        def set_detector_states(self, config: dict[str, Any]) -> None:
            states = config.get("detectors", {}).get("enabled", {})
            text = ", ".join(
                f"{name}: {'enabled' if enabled else 'disabled'}"
                for name, enabled in states.items()
            )
            self.summary.setText("Detectors — " + text)
