"""Main window, with PySide6 preferred and a tkinter/CustomTkinter fallback."""

from __future__ import annotations

import logging
import queue
from pathlib import Path
from typing import Any

from core.config import project_root, resolve_path
from core.storage import Storage
from gui.worker import ThreadAnalysisWorker
from reports import generate_pdf

logger = logging.getLogger(__name__)

try:
    from PySide6.QtCore import QSize
    from PySide6.QtGui import QIcon, QPixmap
    from PySide6.QtWidgets import (
        QCheckBox,
        QFileDialog,
        QFrame,
        QHBoxLayout,
        QLabel,
        QMainWindow,
        QMessageBox,
        QProgressBar,
        QPushButton,
        QStatusBar,
        QTabWidget,
        QToolBar,
        QVBoxLayout,
        QWidget,
    )

    from .views import DashboardView, IncidentsView, LogExplorerView, RulesView
    from .worker import QtAnalysisWorker

    PYSIDE_AVAILABLE = QtAnalysisWorker is not None
except Exception:  # pragma: no cover - exercised when PySide6 is absent
    PYSIDE_AVAILABLE = False

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    import customtkinter as ctk

    CTK_AVAILABLE = True
    TK_ROOT = ctk.CTk
except ImportError:
    CTK_AVAILABLE = False
    TK_ROOT = tk.Tk

_APP_QSS = """
QMainWindow, QWidget { background: #0f172a; color: #e2e8f0; font-family: 'Segoe UI', Arial, sans-serif; }
QToolBar { background: #0b1220; color: #f8fafc; spacing: 6px; padding: 6px; border-bottom: 1px solid #1e293b; }
QToolBar QToolButton { color: #f8fafc; background: #1e293b; border: 1px solid #334155; border-radius: 6px; padding: 5px 10px; }
QToolBar QToolButton:hover { background: #2563eb; border-color: #38bdf8; }
QToolBar QCheckBox { color: #e2e8f0; padding: 0 6px; }
QTabWidget::pane { border: 1px solid #334155; background: #0f172a; }
QTabBar::tab { background: #1e293b; color: #94a3b8; padding: 8px 18px; border-top-left-radius: 6px; border-top-right-radius: 6px; margin-right: 3px; }
QTabBar::tab:selected { background: #2563eb; color: #ffffff; font-weight: 600; }
QTableWidget { background: #111827; alternate-background-color: #1e293b; color: #e2e8f0; gridline-color: #1e293b; border: 1px solid #334155; border-radius: 6px; }
QTableWidget::item:selected { background: #1d4ed8; color: #ffffff; }
QHeaderView::section { background: #1e293b; color: #f8fafc; padding: 6px; border: none; border-bottom: 1px solid #334155; font-weight: 600; }
QTextBrowser, QPlainTextEdit, QLineEdit, QComboBox { background: #111827; color: #e2e8f0; border: 1px solid #334155; border-radius: 6px; padding: 4px 6px; }
QPushButton { background: #1e293b; color: #f8fafc; border: 1px solid #334155; border-radius: 6px; padding: 6px 12px; }
QPushButton:hover { background: #2563eb; border-color: #38bdf8; }
QPushButton:disabled { color: #64748b; background: #0f172a; }
QStatusBar { background: #0b1220; color: #cbd5e1; border-top: 1px solid #1e293b; }
QProgressBar { background: #1e293b; border: 1px solid #334155; border-radius: 5px; text-align: center; color: #f8fafc; }
QProgressBar::chunk { background: #38bdf8; border-radius: 4px; }
"""


if PYSIDE_AVAILABLE:

    class PySideMainWindow(QMainWindow):  # type: ignore[misc]
        """PySide6 main window; every heavy action is delegated to the worker."""

        def __init__(self, config: dict, storage: Storage):
            super().__init__()
            self.config = config
            self.storage = storage
            self.paths: list[Path] = []
            self.setWindowTitle("Intelligent Log Analysis Tool — SOC Console")
            self.resize(1360, 860)
            self._logo_path = project_root() / "assets" / "logo.svg"
            if self._logo_path.is_file():
                self.setWindowIcon(QIcon(str(self._logo_path)))
            self.setStyleSheet(_APP_QSS)
            self.worker = QtAnalysisWorker(storage, config, self)
            self._build_ui()
            self._connect_worker()
            self.worker.refresh()

        def _connect_worker(self) -> None:
            self.worker.progress.connect(self._on_progress)
            self.worker.taskFinished.connect(self._on_finished)
            self.worker.error.connect(self._on_error)
            self.worker.metricsReady.connect(self._on_metrics)
            self.worker.incidentsReady.connect(self.incidents.set_incidents)
            self.worker.eventsReady.connect(self.explorer.set_events)
            self.worker.reportReady.connect(self._on_report)
            self.explorer.filterChanged.connect(
                lambda filters: self.worker.refresh(**filters)
            )
            self.incidents.incidentUpdated.connect(
                lambda incident_id, status, notes: self.worker.submit(
                    "set_status", incident_id=incident_id, status=status, notes=notes
                )
            )
            self.rules.rulesReloaded.connect(lambda: self.worker.submit("reload_rules"))

        def _build_ui(self) -> None:
            toolbar = QToolBar("Actions")
            toolbar.setMovable(False)
            self.addToolBar(toolbar)
            actions = (
                ("Select files", self.select_files),
                ("Select folder", self.select_folder),
                ("Scan", lambda: self.start_scan(reset=False)),
                ("Rescan all", lambda: self.start_scan(reset=True)),
                ("Live watch", self.start_watch),
                ("Stop watch", self.stop_worker),
                ("Refresh", lambda: self.worker.refresh(**self.explorer.current_filters())),
                ("Export HTML", lambda: self.export_report("html")),
                ("Export JSON", lambda: self.export_report("json")),
                ("Export CSV", lambda: self.export_report("csv")),
                ("Dispatch alerts", self.dispatch_alerts),
                ("Test alerts", lambda: self.worker.submit("test_alerts")),
                ("Clear DB", self.clear_database),
            )
            for label, slot in actions:
                action = toolbar.addAction(label)
                action.triggered.connect(slot)

            self.recursive_checkbox = QCheckBox("Recursive")
            self.recursive_checkbox.setChecked(True)
            toolbar.addWidget(self.recursive_checkbox)

            self.progress = QProgressBar()
            self.progress.setRange(0, 100)
            self.progress.setMaximumWidth(220)
            self.status_label = QLabel("Ready")
            status = QStatusBar()
            status.addWidget(self.status_label, 1)
            status.addPermanentWidget(self.progress)
            self.setStatusBar(status)

            # Branded SOC header bar with logo + live state + 1-click sample scan
            container = QWidget()
            root_layout = QVBoxLayout(container)
            root_layout.setContentsMargins(10, 8, 10, 8)
            root_layout.setSpacing(8)

            banner = QFrame()
            banner.setStyleSheet(
                "QFrame { background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 6px 10px; }"
            )
            banner_layout = QHBoxLayout(banner)
            banner_layout.setContentsMargins(8, 4, 8, 4)

            if self._logo_path.is_file():
                logo_label = QLabel()
                pixmap = QIcon(str(self._logo_path)).pixmap(QSize(40, 40))
                if not pixmap.isNull():
                    logo_label.setPixmap(pixmap)
                logo_label.setStyleSheet("border: none; background: transparent;")
                banner_layout.addWidget(logo_label)

            title_box = QVBoxLayout()
            title_box.setSpacing(1)
            app_title = QLabel("Intelligent Log Analyzer")
            app_title.setStyleSheet("font-size: 17px; font-weight: 700; color: #f8fafc; border: none;")
            app_sub = QLabel("Multi-Format Parser • Rules / Statistical / ML Anomaly Engine • Incident Triage")
            app_sub.setStyleSheet("font-size: 11px; color: #94a3b8; border: none;")
            title_box.addWidget(app_title)
            title_box.addWidget(app_sub)
            banner_layout.addLayout(title_box, 1)

            self.watch_badge = QLabel("● IDLE")
            self.watch_badge.setStyleSheet(
                "background: #0f172a; color: #94a3b8; border: 1px solid #334155; "
                "border-radius: 12px; padding: 4px 12px; font-weight: 600; font-size: 11px;"
            )
            banner_layout.addWidget(self.watch_badge)

            sample_btn = QPushButton("Scan Sample Logs")
            sample_btn.setStyleSheet(
                "QPushButton { background: #2563eb; color: #ffffff; border: 1px solid #38bdf8; font-weight: 600; }"
                "QPushButton:hover { background: #1d4ed8; }"
            )
            sample_btn.clicked.connect(self.scan_sample_logs)
            banner_layout.addWidget(sample_btn)

            root_layout.addWidget(banner)

            self.dashboard = DashboardView()
            self.incidents = IncidentsView()
            self.explorer = LogExplorerView()
            self.rules = RulesView(
                resolve_path(
                    self.config.get("detectors", {}).get(
                        "rules_file", "rules/default_rules.yaml"
                    )
                )
            )
            self.rules.set_detector_states(self.config)
            tabs = QTabWidget()
            tabs.addTab(self.dashboard, "Dashboard")
            tabs.addTab(self.incidents, "Incidents")
            tabs.addTab(self.explorer, "Log Explorer")
            tabs.addTab(self.rules, "Rules")
            root_layout.addWidget(tabs, 1)
            self.setCentralWidget(container)

        def _set_watch_badge(self, active: bool) -> None:
            if active:
                self.watch_badge.setText("● LIVE WATCHING")
                self.watch_badge.setStyleSheet(
                    "background: #064e3b; color: #34d399; border: 1px solid #10b981; "
                    "border-radius: 12px; padding: 4px 12px; font-weight: 700; font-size: 11px;"
                )
            else:
                self.watch_badge.setText("● IDLE")
                self.watch_badge.setStyleSheet(
                    "background: #0f172a; color: #94a3b8; border: 1px solid #334155; "
                    "border-radius: 12px; padding: 4px 12px; font-weight: 600; font-size: 11px;"
                )

        def _on_progress(self, payload: Any) -> None:
            message, percent = payload if isinstance(payload, tuple) else (payload, 0)
            self.status_label.setText(str(message))
            self.dashboard.set_status(str(message))
            self.progress.setValue(int(percent))

        def _on_finished(self, kind: str) -> None:
            if kind == "watch":
                self._set_watch_badge(False)
                self.status_label.setText("Live watch stopped")

        def _on_error(self, message: str) -> None:
            self._set_watch_badge(False)
            self.status_label.setText(message)
            QMessageBox.warning(self, "Worker error", message)

        def _on_metrics(self, metrics: dict[str, Any]) -> None:
            self.dashboard.set_metrics(metrics)
            self.dashboard.set_top_entities(metrics.get("top_entities", []))
            self.explorer.update_metadata(metrics)

        def _on_report(self, path: str) -> None:
            output = Path(path)
            if output.suffix.lower() == ".html" and self.config.get("reports", {}).get("pdf", False):
                pdf_path = generate_pdf(output, output.with_suffix(".pdf"))
                if pdf_path is not None:
                    output = pdf_path
            self.status_label.setText(f"Report: {output}")
            QMessageBox.information(self, "Report ready", f"Saved to:\n{output}")

        def _require_paths(self) -> bool:
            if self.paths:
                return True
            QMessageBox.information(self, "No input", "Select a log file or folder first.")
            return False

        def scan_sample_logs(self) -> None:
            sample_dir = project_root() / "tests" / "sample_logs"
            if not sample_dir.is_dir():
                QMessageBox.warning(self, "Missing samples", f"Not found: {sample_dir}")
                return
            self.paths = [sample_dir]
            self.start_scan(reset=True)

        def select_files(self) -> None:
            files, _ = QFileDialog.getOpenFileNames(
                self,
                "Select log files",
                "",
                "Log files (*.log *.txt *.json *.jsonl *.out *.csv);;All files (*)",
            )
            if files:
                self.paths = [Path(item) for item in files]
                self.status_label.setText(f"Selected {len(self.paths)} file(s)")

        def select_folder(self) -> None:
            folder = QFileDialog.getExistingDirectory(self, "Select log folder")
            if folder:
                self.paths = [Path(folder)]
                self.status_label.setText(f"Selected folder: {folder}")

        def start_scan(self, reset: bool = False) -> None:
            if not self._require_paths():
                return
            self.worker.submit(
                "scan",
                paths=[str(path) for path in self.paths],
                recursive=self.recursive_checkbox.isChecked(),
                reset=reset,
            )

        def start_watch(self) -> None:
            if not self._require_paths():
                return
            self._set_watch_badge(True)
            self.worker.submit(
                "watch",
                paths=[str(path) for path in self.paths],
                recursive=self.recursive_checkbox.isChecked(),
            )

        def stop_worker(self) -> None:
            self.worker.stop_watch()
            self._set_watch_badge(False)
            self.status_label.setText("Stopping live watch...")

        def export_report(self, fmt: str = "html") -> None:
            self.worker.submit("export_report", format=fmt)

        def dispatch_alerts(self) -> None:
            self.worker.submit("dispatch")

        def clear_database(self) -> None:
            reply = QMessageBox.question(
                self,
                "Clear database",
                "Delete all stored events, incidents, baselines, and file checkpoints?",
            )
            if reply == QMessageBox.Yes:
                self.worker.submit("clear_db")

        def closeEvent(self, event: Any) -> None:  # noqa: N802 - Qt naming
            self.worker.stop()
            self.worker.wait(3000)
            self.worker.close()
            super().closeEvent(event)


class TkMainWindow:
    """tkinter/CustomTkinter fallback with the same worker-backed actions."""

    def __init__(self, config: dict, storage: Storage):
        self.config = config
        self.paths: list[Path] = []
        self.root = TK_ROOT()
        self.root.title("Intelligent Log Analysis Tool")
        self.root.geometry("1220x760")
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.worker = ThreadAnalysisWorker(storage, config, self._on_signal)
        self._build_ui()
        self.worker.refresh()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.after(100, self._poll_signals)

    def _on_signal(self, channel: str, value: Any) -> None:
        self._ui_queue.put((channel, value))

    def _poll_signals(self) -> None:
        """Drain worker results on the UI thread (Tk is not thread-safe)."""
        while True:
            try:
                channel, value = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            self._apply(channel, value)
        self.root.after(100, self._poll_signals)

    def _build_ui(self) -> None:
        toolbar = ttk.Frame(self.root, padding=6)
        toolbar.pack(fill="x")
        buttons = (
            ("Select files", self.select_files),
            ("Select folder", self.select_folder),
            ("Scan", lambda: self.start_scan(reset=False)),
            ("Rescan all", lambda: self.start_scan(reset=True)),
            ("Live watch", self.start_watch),
            ("Stop watch", self.worker.stop_watch),
            ("Refresh", lambda: self.worker.refresh()),
            ("Export HTML", lambda: self.export_report("html")),
            ("Export JSON", lambda: self.export_report("json")),
            ("Dispatch alerts", self.dispatch_alerts),
            ("Clear DB", self.clear_database),
        )
        for index, (label, command) in enumerate(buttons):
            ttk.Button(toolbar, text=label, command=command).grid(row=0, column=index, padx=2)
        self.recursive_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(toolbar, text="Recursive", variable=self.recursive_var).grid(
            row=0, column=len(buttons), padx=6
        )

        self.status = ttk.Label(self.root, text="Ready", anchor="w")
        self.status.pack(fill="x", padx=8)
        self.progress = ttk.Progressbar(self.root, mode="determinate", maximum=100)
        self.progress.pack(fill="x", padx=8, pady=(0, 6))

        notebook = ttk.Notebook(self.root)
        notebook.pack(fill="both", expand=True, padx=8, pady=8)

        dashboard = ttk.Frame(notebook, padding=10)
        cards_frame = ttk.Frame(dashboard)
        cards_frame.pack(fill="x")
        self.metric_labels: dict[str, ttk.Label] = {}
        for index, (key, caption) in enumerate(
            (
                ("events", "Events"),
                ("incidents", "Incidents"),
                ("open_incidents", "Open"),
                ("critical_incidents", "Critical"),
                ("alerts", "Alerts"),
                ("sources", "Sources"),
            )
        ):
            frame = ttk.LabelFrame(cards_frame, text=caption, padding=8)
            frame.grid(row=index // 3, column=index % 3, padx=6, pady=6, sticky="nsew")
            label = ttk.Label(frame, text="0", font=("TkDefaultFont", 18))
            label.pack()
            self.metric_labels[key] = label
        self.entity_tree = ttk.Treeview(dashboard, columns=("entity", "count"), show="headings", height=10)
        self.entity_tree.heading("entity", text="Entity")
        self.entity_tree.heading("count", text="Alerts")
        self.entity_tree.pack(fill="both", expand=True, pady=(12, 0))
        notebook.add(dashboard, text="Dashboard")

        incidents_frame = ttk.Frame(notebook, padding=8)
        self.incident_tree = ttk.Treeview(
            incidents_frame,
            columns=("id", "time", "severity", "title", "ips", "users", "status", "alerts"),
            show="headings",
            height=12,
        )
        for column, heading in zip(
            self.incident_tree["columns"],
            ("ID", "Last seen", "Severity", "Title", "Source IPs", "Users", "Status", "Alerts"),
        ):
            self.incident_tree.heading(column, text=heading)
        self.incident_tree.pack(fill="both", expand=True)
        self.incident_tree.bind("<<TreeviewSelect>>", lambda _: self._show_incident())
        self.incident_detail = tk.Text(incidents_frame, height=10, wrap="word")
        self.incident_detail.pack(fill="both", expand=True, pady=(8, 0))
        status_frame = ttk.Frame(incidents_frame)
        status_frame.pack(fill="x", pady=4)
        ttk.Button(status_frame, text="Investigate", command=lambda: self._set_status("investigating")).pack(side="left")
        ttk.Button(status_frame, text="Close incident", command=lambda: self._set_status("closed")).pack(side="left", padx=4)
        ttk.Button(status_frame, text="Reopen incident", command=lambda: self._set_status("open")).pack(side="left", padx=4)
        notebook.add(incidents_frame, text="Incidents")

        explorer = ttk.Frame(notebook, padding=8)
        controls = ttk.Frame(explorer)
        controls.pack(fill="x")
        self.filter_var = tk.StringVar()
        ttk.Entry(controls, textvariable=self.filter_var, width=50).pack(side="left", padx=2)
        self.severity_var = tk.StringVar(value="ALL")
        ttk.Combobox(
            controls,
            textvariable=self.severity_var,
            values=["ALL", "INFO", "NOTICE", "WARNING", "ERROR", "CRITICAL"],
            width=10,
            state="readonly",
        ).pack(side="left", padx=2)
        ttk.Button(controls, text="Apply filter", command=self.apply_filter).pack(side="left", padx=2)
        ttk.Button(controls, text="Clear", command=self.clear_filter).pack(side="left", padx=2)
        self.event_tree = ttk.Treeview(
            explorer,
            columns=("time", "format", "severity", "ip", "ip_type", "geo", "user", "host", "message"),
            show="headings",
            height=14,
        )
        for column, heading in zip(
            self.event_tree["columns"],
            ("Time", "Format", "Severity", "Src IP", "IP Type", "Geo", "User", "Host", "Message"),
        ):
            self.event_tree.heading(column, text=heading)
        self.event_tree.pack(fill="both", expand=True, pady=(8, 0))
        self.event_tree.bind("<<TreeviewSelect>>", lambda _: self._show_event())
        self.event_detail = tk.Text(explorer, height=8, wrap="word")
        self.event_detail.pack(fill="both", expand=True, pady=(8, 0))
        notebook.add(explorer, text="Log Explorer")

        rules_frame = ttk.Frame(notebook, padding=8)
        rules_path = resolve_path(
            self.config.get("detectors", {}).get("rules_file", "rules/default_rules.yaml")
        )
        rules_text = rules_path.read_text(encoding="utf-8") if rules_path.is_file() else f"Missing: {rules_path}"
        rules_widget = tk.Text(rules_frame, wrap="none")
        rules_widget.insert("1.0", rules_text)
        rules_widget.config(state="disabled")
        rules_widget.pack(fill="both", expand=True)
        notebook.add(rules_frame, text="Rules")

        self._incidents: list[Any] = []
        self._events: list[Any] = []

    def _apply(self, channel: str, value: Any) -> None:
        if channel == "progress":
            message, percent = value if isinstance(value, tuple) else (value, 0)
            self.status.config(text=str(message))
            self.progress["value"] = int(percent)
        elif channel == "error":
            self.status.config(text=str(value))
            messagebox.showerror("Worker error", str(value))
        elif channel == "report":
            self.status.config(text=f"Report: {value}")
            messagebox.showinfo("Report ready", f"Saved to:\n{value}")
        elif channel == "metrics":
            for key, label in self.metric_labels.items():
                label.config(text=str(value.get(key, 0)))
            for item in self.entity_tree.get_children():
                self.entity_tree.delete(item)
            for entity, count in value.get("top_entities", []):
                self.entity_tree.insert("", "end", values=(entity, count))
        elif channel == "incidents":
            self._incidents = value
            for item in self.incident_tree.get_children():
                self.incident_tree.delete(item)
            for incident in value:
                ips = []
                users = []
                for alert in incident.alerts:
                    ip = getattr(alert.event, "src_ip", "") or alert.entity
                    user = getattr(alert.event, "user", "")
                    if ip and ip not in ips:
                        ips.append(ip)
                    if user and user not in users:
                        users.append(user)
                self.incident_tree.insert(
                    "",
                    "end",
                    values=(
                        incident.id or "",
                        incident.last_seen.strftime("%Y-%m-%d %H:%M:%S"),
                        incident.severity,
                        incident.title,
                        ", ".join(ips) or "local",
                        ", ".join(users) or "-",
                        incident.status,
                        len(incident.alerts),
                    ),
                )
        elif channel == "events":
            self._events = value
            for item in self.event_tree.get_children():
                self.event_tree.delete(item)
            for event in value:
                self.event_tree.insert(
                    "",
                    "end",
                    values=(
                        event.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                        event.format,
                        event.severity,
                        getattr(event, "src_ip", "") or event.fields.get("src_ip", "") or "local",
                        getattr(event, "network_scope", "") or event.fields.get("src_ip_class", "") or "Local",
                        getattr(event, "geo_label", ""),
                        getattr(event, "user", "") or event.fields.get("user", ""),
                        getattr(event, "host", "") or event.fields.get("host", "") or event.source,
                        event.message,
                    ),
                )

    def _selected_incident(self) -> Any | None:
        selection = self.incident_tree.selection()
        if not selection:
            return None
        index = self.incident_tree.index(selection[0])
        return self._incidents[index] if 0 <= index < len(self._incidents) else None

    def _show_incident(self) -> None:
        incident = self._selected_incident()
        if incident is None:
            return
        lines = [
            f"{incident.title} [{incident.severity}] status={incident.status} score={incident.score}",
            incident.summary,
            "",
        ]
        lines.extend(
            f"{alert.rule_id} | {alert.severity} | {alert.entity} | {alert.description}"
            for alert in incident.alerts
        )
        self.incident_detail.delete("1.0", "end")
        self.incident_detail.insert("1.0", "\n".join(lines))

    def _set_status(self, status: str) -> None:
        incident = self._selected_incident()
        if incident and incident.id is not None:
            self.worker.submit("set_status", incident_id=incident.id, status=status)

    def _show_event(self) -> None:
        selection = self.event_tree.selection()
        if not selection:
            return
        index = self.event_tree.index(selection[0])
        if 0 <= index < len(self._events):
            event = self._events[index]
            self.event_detail.delete("1.0", "end")
            self.event_detail.insert(
                "1.0", f"RAW:\n{event.raw}\n\nTEMPLATE:\n{event.event_template}"
            )

    def _require_paths(self) -> bool:
        if self.paths:
            return True
        messagebox.showinfo("No input", "Select a log file or folder first.")
        return False

    def select_files(self) -> None:
        files = filedialog.askopenfilenames(title="Select log files")
        if files:
            self.paths = [Path(item) for item in files]
            self.status.config(text=f"Selected {len(self.paths)} file(s)")

    def select_folder(self) -> None:
        folder = filedialog.askdirectory(title="Select log folder")
        if folder:
            self.paths = [Path(folder)]
            self.status.config(text=f"Selected folder: {folder}")

    def start_scan(self, reset: bool = False) -> None:
        if self._require_paths():
            self.worker.submit(
                "scan",
                paths=[str(path) for path in self.paths],
                recursive=self.recursive_var.get(),
                reset=reset,
            )

    def start_watch(self) -> None:
        if self._require_paths():
            self.worker.submit(
                "watch",
                paths=[str(path) for path in self.paths],
                recursive=self.recursive_var.get(),
            )

    def apply_filter(self) -> None:
        severity = self.severity_var.get()
        self.worker.refresh(
            search=self.filter_var.get().strip(),
            severity="" if severity == "ALL" else severity,
        )

    def clear_filter(self) -> None:
        self.filter_var.set("")
        self.severity_var.set("ALL")
        self.apply_filter()

    def export_report(self, fmt: str = "html") -> None:
        self.worker.submit("export_report", format=fmt)

    def dispatch_alerts(self) -> None:
        self.worker.submit("dispatch")

    def clear_database(self) -> None:
        if messagebox.askyesno("Clear database", "Delete all stored events, incidents, and checkpoints?"):
            self.worker.submit("clear_db")

    def mainloop(self) -> None:
        self.root.mainloop()

    def on_close(self) -> None:
        self.worker.close()
        self.root.destroy()
