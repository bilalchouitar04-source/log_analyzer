"""Incidents table and detail pane."""

from __future__ import annotations

from html import escape
from typing import Any

try:
    from PySide6.QtCore import Signal
    from PySide6.QtWidgets import (
        QAbstractItemView,
        QHBoxLayout,
        QHeaderView,
        QPushButton,
        QSplitter,
        QTableWidget,
        QTableWidgetItem,
        QTextBrowser,
        QVBoxLayout,
        QWidget,
    )

    AVAILABLE = True
except ImportError:  # pragma: no cover
    AVAILABLE = False
    QWidget = object  # type: ignore[misc,assignment]
    Signal = None  # type: ignore[assignment]

if AVAILABLE:

    class IncidentsView(QWidget):  # type: ignore[misc]
        """Lists persisted incidents and renders a selected incident's alerts."""

        statusChanged = Signal(int, str)

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            self._incidents: list[Any] = []
            root = QVBoxLayout(self)
            splitter = QSplitter()
            self.table = QTableWidget(0, 6)
            self.table.setHorizontalHeaderLabels(
                ["ID", "Last seen", "Severity", "Title", "Entities", "Alerts"]
            )
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.table.itemSelectionChanged.connect(self._show_selected)
            splitter.addWidget(self.table)

            detail_panel = QWidget()
            detail_layout = QVBoxLayout(detail_panel)
            self.detail = QTextBrowser()
            detail_layout.addWidget(self.detail)
            buttons = QHBoxLayout()
            close_button = QPushButton("Close incident")
            reopen_button = QPushButton("Reopen incident")
            close_button.clicked.connect(lambda: self._request_status("closed"))
            reopen_button.clicked.connect(lambda: self._request_status("open"))
            buttons.addWidget(close_button)
            buttons.addWidget(reopen_button)
            detail_layout.addLayout(buttons)
            splitter.addWidget(detail_panel)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 2)
            root.addWidget(splitter)

        def _request_status(self, status: str) -> None:
            incident = self.selected_incident()
            if incident is not None and incident.id is not None:
                self.statusChanged.emit(incident.id, status)

        def set_incidents(self, incidents: list[Any]) -> None:
            self._incidents = incidents
            self.table.setRowCount(len(incidents))
            for row, incident in enumerate(incidents):
                values = (
                    incident.id or "",
                    incident.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
                    incident.severity,
                    incident.title,
                    ", ".join(incident.entities),
                    len(incident.alerts),
                )
                for column, value in enumerate(values):
                    self.table.setItem(row, column, QTableWidgetItem(str(value)))
            if incidents:
                self.table.selectRow(0)
            else:
                self.detail.clear()

        def selected_incident(self) -> Any | None:
            row = self.table.currentRow()
            return self._incidents[row] if 0 <= row < len(self._incidents) else None

        def _show_selected(self) -> None:
            incident = self.selected_incident()
            if incident is None:
                return
            alerts = "".join(
                "<tr>"
                f"<td>{escape(str(alert.rule_id))}</td>"
                f"<td>{escape(str(alert.severity))}</td>"
                f"<td>{escape(str(alert.entity))}</td>"
                f"<td>{escape(alert.description)}</td></tr>"
                for alert in incident.alerts
            )
            self.detail.setHtml(
                "<h3>" + escape(incident.title) + "</h3>"
                "<p><b>Severity:</b> " + escape(incident.severity)
                + " &nbsp; <b>Status:</b> " + escape(incident.status)
                + " &nbsp; <b>Score:</b> " + escape(str(incident.score)) + "</p>"
                "<p>" + escape(incident.summary) + "</p>"
                "<table border='1' cellpadding='4'><tr><th>Rule</th><th>Severity</th>"
                "<th>Entity</th><th>Description</th></tr>" + alerts + "</table>"
            )
