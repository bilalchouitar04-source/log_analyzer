"""Incidents table, status filter, MITRE tags, and analyst notes pane."""

from __future__ import annotations

import ipaddress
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
        QPlainTextEdit,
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


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


if AVAILABLE:

    class IncidentsView(QWidget):  # type: ignore[misc]
        """Lists persisted incidents, filters by status, and edits triage notes."""

        statusChanged = Signal(int, str)
        incidentUpdated = Signal(int, str, str)

        def __init__(self, parent: Any = None):
            super().__init__(parent)
            self._all_incidents: list[Any] = []
            self._incidents: list[Any] = []
            root = QVBoxLayout(self)

            filter_row = QHBoxLayout()
            filter_row.addWidget(QLabel("Status filter:"))
            self.status_filter = QComboBox()
            self.status_filter.addItems(["ALL", "open", "investigating", "closed", "false_positive"])
            self.status_filter.currentTextChanged.connect(lambda _: self._apply_filter())
            filter_row.addWidget(self.status_filter)
            self.count_label = QLabel("0 incidents")
            self.count_label.setStyleSheet("color: #94a3b8;")
            filter_row.addWidget(self.count_label)
            filter_row.addStretch()
            root.addLayout(filter_row)

            splitter = QSplitter()
            self.table = QTableWidget(0, 8)
            self.table.setHorizontalHeaderLabels(
                ["ID", "Last seen", "Severity", "Title", "Source IPs", "Users", "Status", "Alerts"]
            )
            self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
            self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
            header = self.table.horizontalHeader()
            header.setSectionResizeMode(QHeaderView.Interactive)
            header.setSectionResizeMode(3, QHeaderView.Stretch)
            self.table.verticalHeader().setVisible(False)
            self.table.itemSelectionChanged.connect(self._show_selected)
            splitter.addWidget(self.table)

            detail_panel = QWidget()
            detail_layout = QVBoxLayout(detail_panel)
            self.detail = QTextBrowser()
            detail_layout.addWidget(self.detail, 3)

            detail_layout.addWidget(QLabel("Analyst notes:"))
            self.notes_edit = QPlainTextEdit()
            self.notes_edit.setMaximumHeight(90)
            self.notes_edit.setPlaceholderText("Add triage notes or investigation findings...")
            detail_layout.addWidget(self.notes_edit, 1)

            buttons = QHBoxLayout()
            for label, status in (
                ("Investigate", "investigating"),
                ("Close", "closed"),
                ("False positive", "false_positive"),
                ("Reopen", "open"),
            ):
                btn = QPushButton(label)
                btn.clicked.connect(lambda _=False, s=status: self._request_status(s))
                buttons.addWidget(btn)
            save_notes_btn = QPushButton("Save notes")
            save_notes_btn.clicked.connect(self._save_notes)
            buttons.addWidget(save_notes_btn)
            detail_layout.addLayout(buttons)

            splitter.addWidget(detail_panel)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 2)
            root.addWidget(splitter)

        def _request_status(self, status: str) -> None:
            incident = self.selected_incident()
            if incident is not None and incident.id is not None:
                notes = self.notes_edit.toPlainText().strip()
                self.statusChanged.emit(incident.id, status)
                self.incidentUpdated.emit(incident.id, status, notes)

        def _save_notes(self) -> None:
            incident = self.selected_incident()
            if incident is not None and incident.id is not None:
                self.incidentUpdated.emit(
                    incident.id, incident.status, self.notes_edit.toPlainText().strip()
                )

        @staticmethod
        def _summarize_entities(incident: Any) -> tuple[str, str]:
            ips: list[str] = []
            users: list[str] = []
            for alert in incident.alerts:
                ip = getattr(alert.event, "src_ip", "")
                if not ip and _is_ip(str(alert.entity)):
                    ip = str(alert.entity)
                user = getattr(alert.event, "user", "")
                if not user and not _is_ip(str(alert.entity)) and alert.entity not in ("unknown", "local"):
                    user = str(alert.entity)
                if ip and ip not in ips:
                    ips.append(ip)
                if user and user not in users:
                    users.append(user)
            return (", ".join(ips) or "local", ", ".join(users) or "-")

        def set_incidents(self, incidents: list[Any]) -> None:
            self._all_incidents = list(incidents)
            self._apply_filter()

        def _apply_filter(self) -> None:
            wanted = self.status_filter.currentText()
            if wanted == "ALL":
                self._incidents = list(self._all_incidents)
            else:
                self._incidents = [i for i in self._all_incidents if i.status == wanted]
            self.count_label.setText(f"{len(self._incidents)} shown ({len(self._all_incidents)} total)")

            self.table.setUpdatesEnabled(False)
            self.table.setRowCount(len(self._incidents))
            for row, incident in enumerate(self._incidents):
                ips, users = self._summarize_entities(incident)
                values = (
                    incident.id or "",
                    incident.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
                    incident.severity,
                    incident.title,
                    ips,
                    users,
                    incident.status,
                    len(incident.alerts),
                )
                for column, value in enumerate(values):
                    item = QTableWidgetItem(str(value))
                    if column == 2:
                        color = _SEVERITY_COLORS.get(str(value).upper())
                        if color:
                            item.setForeground(QColor(color))
                    self.table.setItem(row, column, item)
            self.table.resizeColumnsToContents()
            self.table.setUpdatesEnabled(True)
            if self._incidents:
                self.table.selectRow(0)
            else:
                self.detail.clear()
                self.notes_edit.clear()

        def selected_incident(self) -> Any | None:
            row = self.table.currentRow()
            return self._incidents[row] if 0 <= row < len(self._incidents) else None

        def _show_selected(self) -> None:
            incident = self.selected_incident()
            if incident is None:
                return
            self.notes_edit.setPlainText(getattr(incident, "notes", "") or "")
            mitre = getattr(incident, "mitre", []) or []
            mitre_str = ", ".join(mitre) if mitre else "none"
            alerts = "".join(
                "<tr>"
                f"<td>{escape((alert.timestamp or alert.event.timestamp).strftime('%Y-%m-%d %H:%M:%S'))}</td>"
                f"<td>{escape(str(alert.rule_id))}</td>"
                f"<td>{escape(str(alert.severity))}</td>"
                f"<td>{escape(str(alert.entity))}</td>"
                f"<td>{escape(getattr(alert.event, 'src_ip', '') or 'local')}</td>"
                f"<td>{escape(getattr(alert.event, 'user', '') or '-')}</td>"
                f"<td>{escape(alert.description)}</td></tr>"
                for alert in incident.alerts
            )
            ips, users = self._summarize_entities(incident)
            self.detail.setHtml(
                "<h3>" + escape(incident.title) + "</h3>"
                "<p><b>Severity:</b> " + escape(incident.severity)
                + " &nbsp; <b>Status:</b> " + escape(incident.status)
                + " &nbsp; <b>Score:</b> " + escape(str(incident.score))
                + "<br><b>MITRE ATT&amp;CK:</b> " + escape(mitre_str) + "</p>"
                "<p><b>Source IPs:</b> " + escape(ips) + "<br><b>Users:</b> " + escape(users) + "</p>"
                "<p>" + escape(incident.summary) + "</p>"
                "<table border='1' cellpadding='4' cellspacing='0'><tr><th>Time</th><th>Rule</th><th>Severity</th>"
                "<th>Entity</th><th>Src IP</th><th>User</th><th>Description</th></tr>" + alerts + "</table>"
            )
