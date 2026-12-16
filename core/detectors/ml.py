"""Optional Isolation Forest anomaly detector with a warm-up period."""

from __future__ import annotations

import logging
import statistics
from pathlib import Path
from typing import Any

from ..models import Alert, Event, severity_rank

logger = logging.getLogger(__name__)

try:  # optional dependency
    import numpy as np
    from sklearn.ensemble import IsolationForest

    SKLEARN_AVAILABLE = True
except Exception:  # pragma: no cover - exercised only without scikit-learn
    np = None  # type: ignore[assignment]
    IsolationForest = None  # type: ignore[assignment]
    SKLEARN_AVAILABLE = False


class MlDetector:
    """Scores unusual events after enough baseline history has been collected."""

    FEATURE_COUNT = 6

    def __init__(self, config: dict):
        settings = config.get("detectors", {}).get("ml", {})
        self.enabled = bool(config.get("detectors", {}).get("enabled", {}).get("ml", True))
        self.warmup_events = max(10, int(settings.get("warmup_events", 50)))
        self.min_samples = max(8, int(settings.get("min_samples", 40)))
        self.max_samples = max(self.min_samples, int(settings.get("max_samples", 1000)))
        self.fit_interval = max(1, int(settings.get("fit_interval", 20)))
        self.contamination = min(
            0.5, max(0.001, float(settings.get("contamination", 0.02)))
        )
        self.threshold = float(settings.get("score_threshold", -0.35))
        self.samples: list[list[float]] = []
        self.entities: list[str] = []
        self.total_events = 0
        self.warmed_up = False
        self.model: Any | None = None
        self._means: list[float] = []
        self._stds: list[float] = []
        self.events_since_fit = 0
        if not SKLEARN_AVAILABLE and self.enabled:
            logger.warning("scikit-learn unavailable; ML detector uses a numeric fallback")

    @staticmethod
    def entity(event: Event) -> str:
        if event.src_ip:
            return event.src_ip
        if event.user:
            return event.user
        if event.host and event.host != "unknown":
            return event.host
        if event.source:
            return Path(event.source).name
        return "local"

    @staticmethod
    def features(event: Event) -> list[float]:
        fields = event.fields
        status = float(fields.get("status", 0) or 0)
        patterns = fields.get("attack_patterns") or []
        return [
            status / 500.0,
            min(len(event.raw) / 500.0, 10.0),
            severity_rank(event.severity) / 50.0,
            1.0 if fields.get("src_ip_class") == "public" else 0.0,
            float(len(patterns)),
            event.timestamp.hour / 24.0,
        ]

    def _trim_window(self) -> None:
        if len(self.samples) > self.max_samples:
            self.samples = self.samples[-self.max_samples :]
            self.entities = self.entities[-self.max_samples :]

    def _fit(self) -> None:
        if len(self.samples) < self.min_samples:
            self.model = None
            return
        window = self.samples[-self.max_samples :]
        if SKLEARN_AVAILABLE and np is not None and IsolationForest is not None:
            try:
                data = np.asarray(window, dtype=float)
                self.model = IsolationForest(
                    n_estimators=100,
                    contamination=self.contamination,
                    random_state=42,
                ).fit(data)
                self.events_since_fit = 0
                return
            except Exception:
                logger.warning("Isolation Forest fit failed; using numeric fallback", exc_info=True)
        self.model = None
        columns = list(zip(*window))
        self._means = [statistics.fmean(column) for column in columns]
        self._stds = [statistics.pstdev(column) or 1.0 for column in columns]
        self.events_since_fit = 0

    def _score(self, vector: list[float]) -> float:
        if self.model is not None and np is not None:
            try:
                return float(self.model.score_samples(np.asarray([vector], dtype=float))[0])
            except Exception:
                logger.debug("Isolation Forest scoring failed", exc_info=True)
        if not self._means or len(self._means) != len(vector):
            return 0.0
        distance = sum(
            abs(value - mean) / std
            for value, mean, std in zip(vector, self._means, self._stds)
        )
        return -distance / len(vector)

    def load_state(self, payload: dict[str, Any] | None) -> None:
        if not isinstance(payload, dict):
            return
        raw_samples = payload.get("samples", [])
        raw_entities = payload.get("entities", [])
        samples: list[list[float]] = []
        entities: list[str] = []
        for idx, vector in enumerate(raw_samples):
            if isinstance(vector, (list, tuple)) and len(vector) == self.FEATURE_COUNT:
                samples.append([float(value) for value in vector])
                entities.append(str(raw_entities[idx]) if idx < len(raw_entities) else "unknown")
        self.samples = samples[-self.max_samples :]
        self.entities = entities[-self.max_samples :]
        self.total_events = int(payload.get("total_events", len(self.samples)))
        self.warmed_up = bool(payload.get("warmed_up", False))
        self.events_since_fit = 0
        if self.warmed_up:
            self._fit()

    def state_snapshot(self) -> dict[str, Any]:
        keep = min(500, self.max_samples)
        return {
            "total_events": self.total_events,
            "warmed_up": self.warmed_up,
            "samples": self.samples[-keep:],
            "entities": self.entities[-keep:],
        }

    def observe(self, events: list[Event]) -> list[Alert]:
        """Consume events; no alerts are produced before warm-up completes."""
        if not self.enabled or not events:
            return []
        ordered = sorted(events, key=lambda item: item.timestamp)
        pending: list[tuple[Event, list[float], str]] = []
        for event in ordered:
            vector = self.features(event)
            entity = self.entity(event)
            self.total_events += 1
            self.samples.append(vector)
            self.entities.append(entity)
            if not self.warmed_up:
                if self.total_events >= self.warmup_events:
                    self.warmed_up = True
                    self._trim_window()
                    self._fit()
                continue
            pending.append((event, vector, entity))
            self.events_since_fit += 1

        self._trim_window()
        if not self.warmed_up or not pending:
            return []

        if self.model is None and not self._means and len(self.samples) >= self.min_samples:
            self._fit()

        alerts: list[Alert] = []
        for event, vector, entity in pending:
            score = self._score(vector)
            if score > self.threshold:
                continue
            severity = "ERROR" if score < self.threshold - 0.2 else "WARNING"
            alerts.append(
                Alert(
                    rule_id="ml_anomaly",
                    name="ML anomalous event",
                    severity=severity,
                    event=event,
                    entity=entity,
                    description=f"Unusual event pattern detected (anomaly score {score:.3f}).",
                    score=round(max(1.0, -score * 10), 2),
                    tags=["ml", "anomaly"],
                    mitre=["T1078"],
                )
            )

        if self.events_since_fit >= self.fit_interval:
            self._fit()
        return alerts
