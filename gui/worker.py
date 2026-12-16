"""Background worker: all heavy analysis and I/O runs off the UI thread."""

from __future__ import annotations

import logging
import queue
import threading
from pathlib import Path
from typing import Any, Callable

from alerts import AlertManager, EmailDispatcher
from core.config import resolve_path
from core.correlator import Correlator
from core.detectors.ml import MlDetector
from core.detectors.rules import RuleDetector
from core.detectors.statistical import StatisticalDetector
from core.enrich import Enricher
from core.ingest import FileIngestor
from core.models import Event
from core.storage import Storage
from reports import HTMLReportGenerator

try:
    from PySide6.QtCore import QThread, Signal

    QT_AVAILABLE = True
except Exception:  # PySide6 is optional
    QThread = None  # type: ignore[assignment]
    Signal = None  # type: ignore[assignment]
    QT_AVAILABLE = False

logger = logging.getLogger(__name__)


class WorkerBackend:
    """Shared task queue and analysis pipeline, independent of the GUI toolkit."""

    _CHANNELS = {
        "progress": "progress",
        "finished": "taskFinished",
        "error": "error",
        "events": "eventsReady",
        "incidents": "incidentsReady",
        "metrics": "metricsReady",
        "report": "reportReady",
    }

    def __init__(
        self,
        storage: Storage,
        config: dict,
        callback: Callable[[str, Any], None] | None = None,
        start_hook: Callable[[], None] | None = None,
    ):
        self.storage = storage
        self.config = config
        self.callback = callback
        self._start_hook = start_hook
        self._queue: queue.Queue[tuple[str, dict[str, Any]]] = queue.Queue()
        self._stop = threading.Event()
        self._watch_stop = threading.Event()
        self._watch_thread: threading.Thread | None = None
        self._analysis_lock = threading.RLock()
        self.ingestor = FileIngestor(storage, config)
        self.enricher = Enricher(config)
        self.correlator = Correlator(config)
        self.rule_detector = RuleDetector(config)
        self.stat_detector = StatisticalDetector(config)
        self.stat_detector.load_state(storage.get_baseline("statistical"))
        self.ml_detector = MlDetector(config)
        self.ml_detector.load_state(storage.get_baseline("ml"))
        self.alert_manager = AlertManager(config)

    # --- plumbing -----------------------------------------------------
    def submit(self, kind: str, **payload: Any) -> None:
        if kind == "watch":
            self._start_watch(payload)
            return
        if self._stop.is_set():
            self._stop.clear()
        self._queue.put((kind, payload))
        self._start()

    def is_watching(self) -> bool:
        return self._watch_thread is not None and self._watch_thread.is_alive()

    def _start_watch(self, payload: dict[str, Any]) -> None:
        if self.is_watching():
            self._emit("progress", ("Live watch is already running", 0))
            return
        self._watch_stop.clear()
        paths = self._paths(payload)
        recursive = bool(payload.get("recursive", False))

        def _watch_runner() -> None:
            self._emit("progress", ("Live watch started", 0))
            try:
                for batch in self.ingestor.tail(paths, self._watch_stop, recursive=recursive):
                    if self._watch_stop.is_set():
                        break
                    self._emit("progress", (f"New batch: {len(batch)} events", 50))
                    with self._analysis_lock:
                        self._analyze(batch)
            except Exception as exc:
                logger.exception("Live watch failed")
                self._emit("error", f"watch: {exc}")
            finally:
                self._emit("finished", "watch")

        self._watch_thread = threading.Thread(target=_watch_runner, daemon=True)
        self._watch_thread.start()

    def stop_watch(self) -> None:
        self._watch_stop.set()

    def stop(self) -> None:
        self._watch_stop.set()
        self._stop.set()

    def close(self) -> None:
        self.stop()
        if self._watch_thread is not None and self._watch_thread.is_alive():
            self._watch_thread.join(timeout=2.0)
        self.enricher.close()
        self.storage.close()

    def _start(self) -> None:
        if self._start_hook is not None:
            self._start_hook()

    def _emit(self, channel: str, value: Any = None) -> None:
        attribute = self._CHANNELS[channel]
        signal = getattr(self, attribute, None)
        if signal is not None and hasattr(signal, "emit"):
            signal.emit(value)
        elif self.callback is not None:
            self.callback(channel, value)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                kind, payload = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                self._execute(kind, payload)
                self._emit("finished", kind)
            except Exception as exc:
                logger.exception("Worker task failed: %s", kind)
                self._emit("error", f"{kind}: {exc}")

    # --- helpers -------------------------------------------------------
    @staticmethod
    def _paths(payload: dict[str, Any]) -> list[Path]:
        return [Path(str(item)) for item in payload.get("paths", []) if item]

    def _collect_metrics(self, filtered_total: int | None = None) -> dict[str, Any]:
        metrics: dict[str, Any] = dict(self.storage.metrics())
        metrics["top_entities"] = self.storage.top_entities()
        metrics["severity_breakdown"] = self.storage.severity_breakdown()
        metrics["format_breakdown"] = self.storage.format_breakdown()
        metrics["sources_list"] = self.storage.list_sources()
        if filtered_total is not None:
            metrics["filtered_events"] = filtered_total
        return metrics

    def _analyze(self, events: list[Event]) -> None:
        for event in events:
            self.enricher.enrich_event(event)
        self.storage.save_events(events)

        alerts = list(self.rule_detector.evaluate(events))
        statistical_alerts = self.stat_detector.observe(events)
        self.storage.set_baseline("statistical", self.stat_detector.state_snapshot())
        alerts.extend(statistical_alerts)
        ml_alerts = self.ml_detector.observe(events)
        self.storage.set_baseline("ml", self.ml_detector.state_snapshot())
        alerts.extend(ml_alerts)

        for alert in alerts:
            self.enricher.enrich_alert(alert)

        open_incidents = self.storage.get_incidents(status="open", limit=500)
        incidents = self.correlator.correlate(alerts, open_incidents)
        for incident in incidents:
            self.storage.save_incident(incident)

        dispatched = 0
        if alerts and self.alert_manager.enabled and self.alert_manager.auto_dispatch:
            results = self.alert_manager.dispatch(alerts, incidents)
            dispatched = sum(result.success for result in results)

        self._emit("metrics", self._collect_metrics())
        self._emit("incidents", self.storage.get_incidents(limit=200))
        self._emit("events", self.storage.get_events(limit=300))
        extra = f", dispatched {dispatched} alerts" if dispatched else ""
        self._emit(
            "progress",
            (
                f"Analyzed {len(events)} events: {len(alerts)} alerts, "
                f"{len(incidents)} incidents tracked{extra}",
                100,
            ),
        )

    def _execute(self, kind: str, payload: dict[str, Any]) -> None:
        if kind == "scan":
            paths = self._paths(payload)
            self._emit("progress", ("Reading log files...", 10))
            with self._analysis_lock:
                events = self.ingestor.scan(
                    paths,
                    recursive=bool(payload.get("recursive", False)),
                    reset=bool(payload.get("reset", False)),
                )
                self._emit("progress", (f"Parsed {len(events)} events", 40))
                self._analyze(events)

        elif kind == "refresh":
            search = payload.get("search") or None
            severity = payload.get("severity") or None
            format_name = payload.get("format_name") or None
            source = payload.get("source") or None
            limit = int(payload.get("limit", 300))
            page_offset = int(payload.get("page_offset", 0))
            events = self.storage.get_events(
                source=source,
                severity=severity,
                format_name=format_name,
                search=search,
                limit=limit,
                page_offset=page_offset,
            )
            filtered_total = self.storage.count_events(
                source=source,
                severity=severity,
                format_name=format_name,
                search=search,
            )
            metrics = self._collect_metrics(filtered_total=filtered_total)
            metrics["page_offset"] = page_offset
            metrics["page_size"] = limit
            self._emit("metrics", metrics)
            self._emit("events", events)
            self._emit("incidents", self.storage.get_incidents(limit=200))
            self._emit("progress", ("View refreshed", 100))

        elif kind == "export_report":
            fmt = str(payload.get("format", "html")).lower()
            incidents = self.storage.get_incidents(limit=200)
            events = self.storage.get_events(limit=300)
            metrics = self._collect_metrics()
            generator = HTMLReportGenerator(
                resolve_path(self.config.get("reports", {}).get("output_dir", "reports_output")),
                self.config,
            )
            self._emit("progress", (f"Generating {fmt.upper()} report...", 30))
            if fmt == "json":
                output = generator.generate_json(incidents, events, metrics)
            elif fmt == "csv":
                output = generator.generate_csv(incidents)
            else:
                output = generator.generate(incidents, events, metrics)
            self._emit("report", str(output))
            self._emit("progress", (f"Report saved: {output}", 100))

        elif kind == "dispatch":
            incidents = self.storage.get_incidents(limit=200)
            wanted = payload.get("incident_ids")
            selected = set(wanted) if wanted else None
            alerts = [
                alert
                for incident in incidents
                if selected is None or incident.id in selected
                for alert in incident.alerts
            ]
            self._emit("progress", (f"Dispatching {len(alerts)} alerts...", 20))
            results = self.alert_manager.dispatch(alerts, incidents)
            sent = sum(result.success for result in results)
            self._emit("progress", (f"Dispatched {sent}/{len(results)} messages", 100))

        elif kind == "set_status":
            incident_id = int(payload.get("incident_id", 0))
            status = payload.get("status")
            notes = payload.get("notes")
            if incident_id:
                self.storage.update_incident(
                    incident_id,
                    status=str(status) if status is not None else None,
                    notes=str(notes) if notes is not None else None,
                )
                self._execute("refresh", {})

        elif kind == "clear_db":
            with self._analysis_lock:
                self.storage.clear_all()
                self.ingestor = FileIngestor(self.storage, self.config)
                self.rule_detector = RuleDetector(self.config)
                self.stat_detector = StatisticalDetector(self.config)
                self.ml_detector = MlDetector(self.config)
            self._execute("refresh", {})
            self._emit("progress", ("Database cleared", 100))

        elif kind == "reload_rules":
            with self._analysis_lock:
                self.rule_detector = RuleDetector(self.config)
                self.stat_detector.enabled = bool(
                    self.config.get("detectors", {}).get("enabled", {}).get("statistical", True)
                )
                self.ml_detector.enabled = bool(
                    self.config.get("detectors", {}).get("enabled", {}).get("ml", True)
                )
            self._emit("progress", (f"Loaded {len(self.rule_detector.rules)} rules", 100))

        elif kind == "test_alerts":
            email_cfg = self.config.get("alerts", {}).get("email", {})
            smtp_ok = EmailDispatcher(email_cfg).test_connection() if email_cfg.get("enabled") else None
            tg_cfg = self.config.get("alerts", {}).get("telegram", {})
            wh_cfg = self.config.get("alerts", {}).get("webhook", {})
            parts = []
            if smtp_ok is not None:
                parts.append(f"Email: {'OK' if smtp_ok else 'FAILED'}")
            else:
                parts.append("Email: disabled")
            parts.append(f"Telegram: {'configured' if tg_cfg.get('enabled') and tg_cfg.get('bot_token') else 'disabled'}")
            parts.append(f"Webhook: {'configured' if wh_cfg.get('enabled') and wh_cfg.get('url') else 'disabled'}")
            self._emit("progress", (" | ".join(parts), 100))

        else:
            raise ValueError(f"Unknown worker task: {kind}")

    def refresh(self, **filters: Any) -> None:
        self.submit("refresh", **filters)


if QT_AVAILABLE and QThread is not None:

    class QtAnalysisWorker(QThread):
        """QThread adapter emitting typed signals for the Qt UI."""

        progress = Signal(object)
        taskFinished = Signal(str)
        error = Signal(str)
        eventsReady = Signal(list)
        incidentsReady = Signal(list)
        metricsReady = Signal(dict)
        reportReady = Signal(str)

        def __init__(self, storage: Storage, config: dict, parent: Any = None):
            super().__init__(parent)
            self._backend = WorkerBackend(
                storage, config, self._relay, start_hook=self._start
            )

        def _relay(self, channel: str, value: Any) -> None:
            signal = getattr(self, WorkerBackend._CHANNELS[channel], None)
            if signal is not None:
                signal.emit(value)

        def _start(self) -> None:
            if not self.isRunning():
                self.start()

        def run(self) -> None:
            try:
                self._backend._loop()
            finally:
                self._backend.storage.close()

        def submit(self, kind: str, **payload: Any) -> None:
            self._backend.submit(kind, **payload)

        def refresh(self, **filters: Any) -> None:
            self._backend.refresh(**filters)

        def stop_watch(self) -> None:
            self._backend.stop_watch()

        def stop(self) -> None:
            self._backend.stop()
            self.requestInterruption()

        def close(self) -> None:
            self._backend.close()

else:

    QtAnalysisWorker = None  # type: ignore[assignment]


class ThreadAnalysisWorker:
    """Fallback adapter posting results through a callback for tkinter."""

    def __init__(
        self,
        storage: Storage,
        config: dict,
        callback: Callable[[str, Any], None],
    ):
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._backend = WorkerBackend(
            storage, config, callback, start_hook=self._start
        )

    def _start(self) -> None:
        if not self._thread.is_alive():
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def _run(self) -> None:
        self._backend._loop()

    def submit(self, kind: str, **payload: Any) -> None:
        self._backend.submit(kind, **payload)

    def refresh(self, **filters: Any) -> None:
        self._backend.refresh(**filters)

    def stop_watch(self) -> None:
        self._backend.stop_watch()

    def stop(self) -> None:
        self._backend.stop()

    def close(self) -> None:
        self._backend.close()
