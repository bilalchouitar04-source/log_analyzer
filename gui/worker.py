"""Background worker: all heavy analysis and I/O runs off the UI thread."""

from __future__ import annotations

import logging
import queue
import threading
from pathlib import Path
from typing import Any, Callable

from alerts import AlertManager
from core.config import resolve_path
from core.correlator import Correlator
from core.detectors.ml import MlDetector
from core.detectors.rules import RuleDetector
from core.detectors.statistical import StatisticalDetector
from core.enrich import Enricher
from core.ingest import FileIngestor
from core.models import Event
from core.storage import Storage
from reports import HTMLReportGenerator, generate_pdf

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
        if kind != "watch" and self._stop.is_set():
            self._stop.clear()
        self._queue.put((kind, payload))
        self._start()

    def stop(self) -> None:
        self._stop.set()

    def close(self) -> None:
        self.stop()
        self.enricher.close()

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

    # --- tasks ---------------------------------------------------------
    @staticmethod
    def _paths(payload: dict[str, Any]) -> list[Path]:
        return [Path(str(item)) for item in payload.get("paths", []) if item]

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

        self._emit("metrics", self.storage.metrics())
        self._emit("incidents", self.storage.get_incidents(limit=200))
        self._emit("events", self.storage.get_events(limit=300))
        self._emit(
            "progress",
            (
                f"Analyzed {len(events)} events: {len(alerts)} alerts, "
                f"{len(incidents)} incidents tracked",
                100,
            ),
        )

    def _execute(self, kind: str, payload: dict[str, Any]) -> None:
        if kind == "scan":
            paths = self._paths(payload)
            self._emit("progress", ("Reading log files...", 10))
            events = self.ingestor.scan(
                paths,
                recursive=bool(payload.get("recursive", False)),
                reset=bool(payload.get("reset", False)),
            )
            self._emit("progress", (f"Parsed {len(events)} events", 40))
            self._analyze(events)

        elif kind == "watch":
            paths = self._paths(payload)
            self._emit("progress", ("Live watch started", 0))
            for batch in self.ingestor.tail(
                paths, self._stop, recursive=bool(payload.get("recursive", False))
            ):
                if self._stop.is_set():
                    break
                self._emit("progress", (f"New batch: {len(batch)} events", 50))
                self._analyze(batch)

        elif kind == "refresh":
            metrics = self.storage.metrics()
            metrics["top_entities"] = self.storage.top_entities()
            events = self.storage.get_events(
                search=payload.get("search") or None,
                severity=payload.get("severity") or None,
                limit=int(payload.get("limit", 300)),
            )
            self._emit("metrics", metrics)
            self._emit("events", events)
            self._emit("incidents", self.storage.get_incidents(limit=200))
            self._emit("progress", ("View refreshed", 100))

        elif kind == "export_report":
            incidents = self.storage.get_incidents(limit=200)
            events = self.storage.get_events(limit=300)
            metrics = self.storage.metrics()
            metrics["top_entities"] = self.storage.top_entities()
            generator = HTMLReportGenerator(
                resolve_path(self.config.get("reports", {}).get("output_dir", "reports_output")),
                self.config,
            )
            self._emit("progress", ("Generating HTML report...", 30))
            html_path = generator.generate(incidents, events, metrics)
            output = html_path
            if self.config.get("reports", {}).get("pdf", False):
                self._emit("progress", ("Exporting PDF...", 70))
                pdf_path = generate_pdf(html_path, html_path.with_suffix(".pdf"))
                if pdf_path is not None:
                    output = pdf_path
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
            status = str(payload.get("status", "closed"))
            if incident_id:
                self.storage.update_incident_status(incident_id, status)
                self.refresh()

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
            self._backend._loop()

        def submit(self, kind: str, **payload: Any) -> None:
            self._backend.submit(kind, **payload)

        def refresh(self, **filters: Any) -> None:
            self._backend.refresh(**filters)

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
            self._thread.start()

    def _run(self) -> None:
        self._backend._loop()

    def submit(self, kind: str, **payload: Any) -> None:
        self._backend.submit(kind, **payload)

    def refresh(self, **filters: Any) -> None:
        self._backend.refresh(**filters)

    def stop(self) -> None:
        self._backend.stop()

    def close(self) -> None:
        self._backend.close()
