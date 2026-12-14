"""Dashboard view with summary metric cards and top entities."""

from __future__ import annotations

from typing import Any

try:
    from PySide6.QtWidgets import (
        QGridLayout,
        QHeaderView,
        QLabel,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )

    AVAILABLE = True
except ImportError:  # pragma: no cover - fallback toolkit path
    AVAILABLE = False
    QWidget = object  # type: ignore[misc,assignment]

if AVAILABLE:

    class DashboardView(QWidget):  # type: ignore[misc]
        """Read-only dashboard fed by worker metrics."""

        _CARDS = (
            ("events", "Events analyzed"),
            ("incidents", "Incidents"),
            ("open_incidents", "Open"),
            ("critical_incidents", "Critical"),
            ("alerts", "Alerts"),
            ("sources", "Sources"),
        )

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            layout = QVBoxLayout(self)
            heading = QLabel("Security overview")
            heading.setStyleSheet("font-size: 18px; font-weight: 600;")
            layout.addWidget(heading)
            self.status = QLabel("Ready")
            self.status.setWordWrap(True)
            layout.addWidget(self.status)

            grid = QGridLayout()
            self.cards: dict[str, QLabel] = {}
            for index, (key, caption) in enumerate(self._CARDS):
                caption_label = QLabel(caption)
                value = QLabel("0")
                value.setStyleSheet("font-size: 20px; font-weight: 700; color: #2563eb;")
                self.cards[key] = value
                grid.addWidget(caption_label, index // 3, (index % 3) * 2)
                grid.addWidget(value, index // 3, (index % 3) * 2 + 1)
            layout.addLayout(grid)

            layout.addWidget(QLabel("Top alert entities"))
            self.entities = QTableWidget(0, 2)
            self.entities.setHorizontalHeaderLabels(["Entity", "Alerts"])
            self.entities.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.entities.verticalHeader().setVisible(False)
            layout.addWidget(self.entities)

        def set_metrics(self, metrics: dict[str, Any]) -> None:
            for key, label in self.cards.items():
                label.setText(str(metrics.get(key, 0)))

        def set_top_entities(self, entities: list[tuple[str, int]]) -> None:
            self.entities.setRowCount(len(entities))
            for row, (entity, count) in enumerate(entities):
                self.entities.setItem(row, 0, QTableWidgetItem(str(entity)))
                self.entities.setItem(row, 1, QTableWidgetItem(str(count)))

        def set_status(self, text: str) -> None:
            self.status.setText(text)
