"""Filterable, paginated log explorer view with rich parsed event details."""

from __future__ import annotations

from html import escape
from typing import Any

try:
    from PySide6.QtCore import Signal
    from PySide6.QtGui import QColor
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

_SEVERITY_COLORS = {
    "CRITICAL": "#f87171",
    "ERROR": "#fb923c",
    "WARNING": "#facc15",
    "NOTICE": "#60a5fa",
    "INFO": "#94a3b8",
}

if AVAILABLE:

    class LogExplorerView(QWidget):  # type: ignore[misc]
        """Displays stored events with format/source/severity filters and pagination."""

        searchRequested = Signal(str, str)
        filterChanged = Signal(dict)

        PAGE_SIZE = 300

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            self._events: list[Any] = []
            self._page_offset = 0
            self._total_events = 0
            root = QVBoxLayout(self)

            controls = QHBoxLayout()
            self.filter_input = QLineEdit()
            self.filter_input.setPlaceholderText("Search raw events, IPs, users, messages or fields...")
            self.severity = QComboBox()
            self.severity.addItems(["ALL", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"])
            self.format_box = QComboBox()
            self.format_box.addItems(["ALL", "auth", "web", "syslog", "firewall", "json", "raw"])
            self.source_box = QComboBox()
            self.source_box.addItem("ALL")
            self.source_box.setMinimumWidth(160)
            search_button = QPushButton("Apply")
            clear_button = QPushButton("Clear")
            controls.addWidget(QLabel("Filter:"))
            controls.addWidget(self.filter_input, 2)
            controls.addWidget(self.severity)
            controls.addWidget(self.format_box)
            controls.addWidget(self.source_box, 1)
            controls.addWidget(search_button)
            controls.addWidget(clear_button)
            root.addLayout(controls)

            self.filter_input.returnPressed.connect(lambda: self._request_search(reset_page=True))
            search_button.clicked.connect(lambda: self._request_search(reset_page=True))
            clear_button.clicked.connect(self._clear)

            splitter = QSplitter()
            self.table = QTableWidget(0, 10)
            self.table.setHorizontalHeaderLabels(
                [
                    "Time",
                    "Format",
                    "Severity",
                    "Src IP",
                    "Scope",
                    "Geo",
                    "User",
                    "Host / Process",
                    "Port / Action",
                    "Message",
                ]
            )
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            header = self.table.horizontalHeader()
            header.setSectionResizeMode(QHeaderView.Interactive)
            header.setSectionResizeMode(9, QHeaderView.Stretch)
            self.table.verticalHeader().setVisible(False)
            self.table.itemSelectionChanged.connect(self._show_selected)
            splitter.addWidget(self.table)
            self.detail = QTextBrowser()
            splitter.addWidget(self.detail)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 2)
            root.addWidget(splitter)

            pager = QHBoxLayout()
            self.prev_btn = QPushButton("Previous")
            self.next_btn = QPushButton("Next")
            self.page_label = QLabel("Showing 0 events")
            self.prev_btn.clicked.connect(self._prev_page)
            self.next_btn.clicked.connect(self._next_page)
            pager.addWidget(self.prev_btn)
            pager.addWidget(self.next_btn)
            pager.addWidget(self.page_label)
            pager.addStretch()
            root.addLayout(pager)

        def current_filters(self) -> dict[str, Any]:
            severity = self.severity.currentText()
            fmt = self.format_box.currentText()
            source = self.source_box.currentText()
            return {
                "search": self.filter_input.text().strip(),
                "severity": "" if severity == "ALL" else severity,
                "format_name": "" if fmt == "ALL" else fmt,
                "source": "" if source == "ALL" else source,
                "limit": self.PAGE_SIZE,
                "page_offset": self._page_offset,
            }

        def _request_search(self, reset_page: bool = True) -> None:
            if reset_page:
                self._page_offset = 0
            filters = self.current_filters()
            self.searchRequested.emit(filters["search"], filters["severity"])
            self.filterChanged.emit(filters)

        def _clear(self) -> None:
            self.filter_input.clear()
            self.severity.setCurrentIndex(0)
            self.format_box.setCurrentIndex(0)
            self.source_box.setCurrentIndex(0)
            self._request_search(reset_page=True)

        def _prev_page(self) -> None:
            if self._page_offset > 0:
                self._page_offset = max(0, self._page_offset - self.PAGE_SIZE)
                self._request_search(reset_page=False)

        def _next_page(self) -> None:
            if self._page_offset + self.PAGE_SIZE < self._total_events:
                self._page_offset += self.PAGE_SIZE
                self._request_search(reset_page=False)

        def update_metadata(self, metrics: dict[str, Any]) -> None:
            sources = metrics.get("sources_list")
            if isinstance(sources, list):
                current = self.source_box.currentText()
                self.source_box.blockSignals(True)
                self.source_box.clear()
                self.source_box.addItem("ALL")
                for src in sources:
                    self.source_box.addItem(str(src))
                idx = self.source_box.findText(current)
                if idx >= 0:
                    self.source_box.setCurrentIndex(idx)
                self.source_box.blockSignals(False)

            if "filtered_events" in metrics:
                self._total_events = int(metrics["filtered_events"])
            else:
                self._total_events = int(metrics.get("events", len(self._events)))
            if self._total_events == 0:
                self._page_offset = 0
            self._update_pager_label()

        def _update_pager_label(self) -> None:
            if not self._events:
                self.page_label.setText("Showing 0 events")
            else:
                start = self._page_offset + 1
                end = self._page_offset + len(self._events)
                self.page_label.setText(f"Showing {start:,}–{end:,} of {self._total_events:,}")
            self.prev_btn.setEnabled(self._page_offset > 0)
            self.next_btn.setEnabled(self._page_offset + len(self._events) < self._total_events)

        def set_events(self, events: list[Any]) -> None:
            self._events = events
            self.table.setUpdatesEnabled(False)
            self.table.setRowCount(len(events))
            for row, event in enumerate(events):
                src_ip = getattr(event, "src_ip", "") or event.fields.get("src_ip", "") or "local"
                scope = getattr(event, "network_scope", "") or event.fields.get("src_ip_class", "") or "Local"
                host = getattr(event, "host", "") or event.fields.get("host", "")
                proc = getattr(event, "process", "")
                host_proc = f"{host} ({proc})" if host and proc else host or proc or "-"
                port = getattr(event, "port", "")
                action = getattr(event, "action", "")
                port_action = f"{action}:{port}" if action and port else action or port or "-"

                values = (
                    event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                    event.format,
                    event.severity,
                    src_ip,
                    scope,
                    getattr(event, "geo_label", "") or "-",
                    getattr(event, "user", "") or event.fields.get("user", "") or "-",
                    host_proc,
                    port_action,
                    event.message,
                )
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    if column == 2:
                        color = _SEVERITY_COLORS.get(str(value).upper())
                        if color:
                            item.setForeground(QColor(color))
                    self.table.setItem(row, column, item)
            for col in range(9):
                self.table.resizeColumnToContents(col)
            self.table.setUpdatesEnabled(True)
            self._update_pager_label()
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
            context_rows = (
                ("Timestamp", event.timestamp.strftime("%Y-%m-%d %H:%M:%S")),
                ("Format", event.format),
                ("Severity", f"{event.severity} (score: {event.fields.get('severity_score', 0)})"),
                ("Source IP", getattr(event, "src_ip", "") or "local"),
                ("Network scope", getattr(event, "network_scope", "") or "Local / Host"),
                ("GeoIP", getattr(event, "geo_label", "")),
                ("Destination IP", event.fields.get("dst_ip", "")),
                ("Port", getattr(event, "port", "")),
                ("Protocol", event.fields.get("protocol", "")),
                ("User", getattr(event, "user", "")),
                ("Host", getattr(event, "host", "")),
                ("Process", getattr(event, "process", "")),
                ("Action", getattr(event, "action", "")),
                ("Risk tags", ", ".join(event.fields.get("risk_tags") or [])),
                ("Source file", event.source),
            )
            context = "".join(
                f"<tr><td><b>{escape(label)}</b></td><td>{escape(str(value))}</td></tr>"
                for label, value in context_rows
                if value not in ("", None, [])
            )
            self.detail.setHtml(
                "<h3>Parsed Event Summary</h3><table border='1' cellpadding='4' cellspacing='0'>"
                "<tr><th>Field</th><th>Value</th></tr>"
                + context
                + "</table>"
                "<h3>Raw event</h3><pre>" + escape(event.raw) + "</pre>"
                "<h3>Normalized template</h3><pre>" + escape(event.event_template) + "</pre>"
                "<h3>All parsed fields</h3><table border='1' cellpadding='4' cellspacing='0'>"
                "<tr><th>Key</th><th>Value</th></tr>" + fields + "</table>"
            )
