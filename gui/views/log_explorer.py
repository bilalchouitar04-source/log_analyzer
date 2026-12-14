"""Filterable log explorer view."""

from __future__ import annotations

from html import escape
from typing import Any

try:
    from PySide6.QtCore import Signal
    from PySide6.QtWidgets import (
        QAbstractItemView,
        QComboBox,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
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

    class LogExplorerView(QWidget):  # type: ignore[misc]
        """Displays stored events and requests filtered refreshes from the worker."""

        searchRequested = Signal(str, str)

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            self._events: list[Any] = []
            root = QVBoxLayout(self)
            controls = QHBoxLayout()
            self.filter_input = QLineEdit()
            self.filter_input.setPlaceholderText("Search raw events, messages or fields")
            self.severity = QComboBox()
            self.severity.addItems(["ALL", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"])
            search_button = QPushButton("Apply filter")
            clear_button = QPushButton("Clear")
            controls.addWidget(QLabel("Filter:"))
            controls.addWidget(self.filter_input)
            controls.addWidget(self.severity)
            controls.addWidget(search_button)
            controls.addWidget(clear_button)
            root.addLayout(controls)
            self.filter_input.returnPressed.connect(self._request_search)
            search_button.clicked.connect(self._request_search)
            clear_button.clicked.connect(self._clear)

            splitter = QSplitter()
            self.table = QTableWidget(0, 6)
            self.table.setHorizontalHeaderLabels(
                ["Time", "Format", "Severity", "Source IP", "Source", "Message"]
            )
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
            self.table.itemSelectionChanged.connect(self._show_selected)
            splitter.addWidget(self.table)
            self.detail = QTextBrowser()
            splitter.addWidget(self.detail)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 2)
            root.addWidget(splitter)

        def _request_search(self) -> None:
            severity = self.severity.currentText()
            self.searchRequested.emit(
                self.filter_input.text().strip(), "" if severity == "ALL" else severity
            )

        def _clear(self) -> None:
            self.filter_input.clear()
            self.severity.setCurrentIndex(0)
            self._request_search()

        def set_events(self, events: list[Any]) -> None:
            self._events = events
            self.table.setRowCount(len(events))
            for row, event in enumerate(events):
                values = (
                    event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    event.format,
                    event.severity,
                    event.fields.get("src_ip", ""),
                    event.source,
                    event.message,
                )
                for column, value in enumerate(values):
                    self.table.setItem(row, column, QTableWidgetItem(str(value)))
            if not events:
                self.detail.clear()

        def _show_selected(self) -> None:
            row = self.table.currentRow()
            if not 0 <= row < len(self._events):
                return
            event = self._events[row]
            fields = "".join(
                f"<tr><td>{escape(str(key))}</td><td>{escape(str(value))}</td></tr>"
                for key, value in event.fields.items()
            )
            self.detail.setHtml(
                "<h3>Raw event</h3><pre>" + escape(event.raw) + "</pre>"
                "<h3>Template</h3><pre>" + escape(event.event_template) + "</pre>"
                "<h3>Fields</h3><table border='1' cellpadding='3'><tr><th>Key</th>"
                "<th>Value</th></tr>" + fields + "</table>"
            )
