"""Dashboard view with summary metric cards, breakdowns, and top entities."""

from __future__ import annotations

from typing import Any

try:
    from PySide6.QtWidgets import (
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QProgressBar,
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
            ("events", "Events analyzed", "#38bdf8"),
            ("incidents", "Incidents", "#818cf8"),
            ("open_incidents", "Open", "#fbbf24"),
            ("critical_incidents", "Critical", "#f87171"),
            ("alerts", "Alerts", "#22d3ee"),
            ("sources", "Sources", "#34d399"),
        )

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            layout = QVBoxLayout(self)
            layout.setSpacing(12)

            self.status = QLabel("Ready — select log files, a folder, or click Scan Sample Logs.")
            self.status.setStyleSheet("color: #94a3b8; font-size: 13px;")
            self.status.setWordWrap(True)
            layout.addWidget(self.status)

            grid = QGridLayout()
            grid.setSpacing(10)
            self.cards: dict[str, QLabel] = {}
            for index, (key, caption, color) in enumerate(self._CARDS):
                card = QFrame()
                card.setStyleSheet(
                    "QFrame { background: #1e293b; border: 1px solid #334155; "
                    "border-radius: 10px; padding: 10px; }"
                )
                card_layout = QVBoxLayout(card)
                card_layout.setContentsMargins(6, 4, 6, 4)
                value = QLabel("0")
                value.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {color}; border: none;")
                caption_label = QLabel(caption)
                caption_label.setStyleSheet("font-size: 12px; color: #cbd5e1; border: none;")
                card_layout.addWidget(value)
                card_layout.addWidget(caption_label)
                self.cards[key] = value
                grid.addWidget(card, index // 3, index % 3)
            layout.addLayout(grid)

            split_row = QHBoxLayout()
            split_row.setSpacing(12)

            # Severity breakdown panel
            sev_frame = QFrame()
            sev_frame.setStyleSheet(
                "QFrame { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 10px; }"
            )
            sev_layout = QVBoxLayout(sev_frame)
            sev_title = QLabel("Events by severity")
            sev_title.setStyleSheet("font-weight: 600; color: #f8fafc; border: none;")
            sev_layout.addWidget(sev_title)
            self._sev_bars: dict[str, tuple[QProgressBar, QLabel]] = {}
            for sev, color in (
                ("CRITICAL", "#ef4444"),
                ("ERROR", "#f97316"),
                ("WARNING", "#eab308"),
                ("NOTICE", "#3b82f6"),
                ("INFO", "#64748b"),
            ):
                row = QHBoxLayout()
                lbl = QLabel(sev)
                lbl.setFixedWidth(72)
                lbl.setStyleSheet("font-size: 11px; font-weight: 600; color: #e2e8f0; border: none;")
                bar = QProgressBar()
                bar.setTextVisible(False)
                bar.setFixedHeight(10)
                bar.setStyleSheet(
                    "QProgressBar { background: #0f172a; border-radius: 5px; border: none; }"
                    f"QProgressBar::chunk {{ background: {color}; border-radius: 5px; }}"
                )
                count_lbl = QLabel("0")
                count_lbl.setFixedWidth(64)
                count_lbl.setStyleSheet("font-size: 11px; color: #cbd5e1; border: none;")
                row.addWidget(lbl)
                row.addWidget(bar, 1)
                row.addWidget(count_lbl)
                sev_layout.addLayout(row)
                self._sev_bars[sev] = (bar, count_lbl)
            sev_layout.addStretch()
            split_row.addWidget(sev_frame, 1)

            # Format breakdown panel
            fmt_frame = QFrame()
            fmt_frame.setStyleSheet(
                "QFrame { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 10px; }"
            )
            fmt_layout = QVBoxLayout(fmt_frame)
            fmt_title = QLabel("Events by log format")
            fmt_title.setStyleSheet("font-weight: 600; color: #f8fafc; border: none;")
            fmt_layout.addWidget(fmt_title)
            self.formats_table = QTableWidget(0, 2)
            self.formats_table.setHorizontalHeaderLabels(["Format", "Events"])
            self.formats_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.formats_table.verticalHeader().setVisible(False)
            self.formats_table.setMaximumHeight(170)
            fmt_layout.addWidget(self.formats_table)
            split_row.addWidget(fmt_frame, 1)
            layout.addLayout(split_row)

            ent_lbl = QLabel("Top alert entities (Source IP / User / Host)")
            ent_lbl.setStyleSheet("font-weight: 600; color: #f8fafc;")
            layout.addWidget(ent_lbl)
            self.entities = QTableWidget(0, 2)
            self.entities.setHorizontalHeaderLabels(["Entity", "Alerts"])
            self.entities.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.entities.verticalHeader().setVisible(False)
            layout.addWidget(self.entities)

        def set_metrics(self, metrics: dict[str, Any]) -> None:
            for key, label in self.cards.items():
                label.setText(f"{int(metrics.get(key, 0)):,}")

            sev_counts = metrics.get("severity_breakdown") or {}
            total = max(1, sum(int(v) for v in sev_counts.values()))
            for sev, (bar, count_lbl) in self._sev_bars.items():
                val = int(sev_counts.get(sev, 0))
                bar.setMaximum(total)
                bar.setValue(val)
                count_lbl.setText(f"{val:,}")

            fmt_counts = sorted(
                (metrics.get("format_breakdown") or {}).items(),
                key=lambda item: (-int(item[1]), item[0]),
            )
            self.formats_table.setUpdatesEnabled(False)
            self.formats_table.setRowCount(len(fmt_counts))
            for row, (fmt, count) in enumerate(fmt_counts):
                self.formats_table.setItem(row, 0, QTableWidgetItem(str(fmt)))
                self.formats_table.setItem(row, 1, QTableWidgetItem(f"{int(count):,}"))
            self.formats_table.setUpdatesEnabled(True)

        def set_top_entities(self, entities: list[tuple[str, int]]) -> None:
            self.entities.setUpdatesEnabled(False)
            self.entities.setRowCount(len(entities))
            for row, (entity, count) in enumerate(entities):
                self.entities.setItem(row, 0, QTableWidgetItem(str(entity)))
                self.entities.setItem(row, 1, QTableWidgetItem(str(count)))
            self.entities.setUpdatesEnabled(True)

        def set_status(self, text: str) -> None:
            self.status.setText(text)
