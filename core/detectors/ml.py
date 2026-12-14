"""Optional Isolation Forest anomaly detector with a warm-up period."""

from __future__ import annotations

import logging
import statistics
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

    def __init__(self, config: dict):
        settings = config.get("detectors", {}).get("ml", {})
        self.enabled = bool(config.get("detectors", {}).get("enabled", {}).get("ml", True))
        self.warmup_events = max(10, int(settings.get("warmup_events", 50)))
        self.min_samples = max(8, int(settings.get("min_samples", 40)))
        self.fit_interval = 20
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
        self.last_fit = 0
        self.scored_upto = 0
        if not SKLEARN_AVAILABLE and self.enabled:
            logger.warning("scikit-learn unavailable; ML detector uses a numeric fallback")

    @staticmethod
    def entity(event: Event) -> str:
        for key in ("src_ip", "source_ip", "user", "host"):
            value = event.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return "unknown"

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

    def _fit(self) -> None:
        if len(self.samples) < self.min_samples:
            self.model = None
            return
        if SKLEARN_AVAILABLE and np is not None and IsolationForest is not None:
            try:
                data = np.asarray(self.samples, dtype=float)
                self.model = IsolationForest(
                    n_estimators=100,
                    contamination=self.contamination,
                    random_state=42,
                ).fit(data)
                self.last_fit = len(self.samples)
                return
            except Exception:
                logger.warning("Isolation Forest fit failed; using numeric fallback", exc_info=True)
        self.model = None
        columns = list(zip(*self.samples))
        self._means = [statistics.fmean(column) for column in columns]
        self._stds = [statistics.pstdev(column) or 1.0 for column in columns]
        self.last_fit = len(self.samples)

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
        self.samples = [
            [float(value) for value in vector]
            for vector in payload.get("samples", [])
            if isinstance(vector, (list, tuple))
        ]
        self.entities = [str(item) for item in payload.get("entities", [])]
        self.total_events = int(payload.get("total_events", 0))
        self.warmed_up = bool(payload.get("warmed_up", False))
        self.scored_upto = len(self.samples)
        if self.warmed_up:
            self._fit()
            self.scored_upto = len(self.samples)

    def state_snapshot(self) -> dict[str, Any]:
        keep = 500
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
        alerts: list[Alert] = []
        for event in ordered:
            self.total_events += 1
            self.samples.append(self.features(event))
            self.entities.append(self.entity(event))
            if not self.warmed_up and self.total_events >= self.warmup_events:
                self.warmed_up = True
                self._fit()
                self.scored_upto = len(self.samples)
                continue
            if self.warmed_up and len(self.samples) - self.last_fit >= self.fit_interval:
                self._fit()
                self.scored_upto = len(self.samples)

        start = self.scored_upto
        for index in range(start, len(self.samples)):
            score = self._score(self.samples[index])
            if score > self.threshold:
                continue
            event = ordered[index - start]
            entity = self.entities[index]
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
                )
            )
        self.scored_upto = len(self.samples)
        return alerts
