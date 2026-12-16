"""Rolling z-score and new-entity detection with a baseline warm-up period."""

from __future__ import annotations

import logging
import statistics
from datetime import datetime
from typing import Any

from ..models import Alert, Event

logger = logging.getLogger(__name__)

MAX_BUCKETS_PER_ENTITY = 120


class StatisticalDetector:
    """Detects volume anomalies and first-seen entities after warm-up."""

    def __init__(self, config: dict):
        settings = config.get("detectors", {}).get("statistical", {})
        self.enabled = bool(
            config.get("detectors", {}).get("enabled", {}).get("statistical", True)
        )
        self.warmup_events = max(1, int(settings.get("warmup_events", 40)))
        self.min_samples = max(3, int(settings.get("min_samples", 8)))
        self.bucket_seconds = max(1, int(settings.get("bucket_seconds", 60)))
        self.zscore_threshold = float(settings.get("zscore_threshold", 3.0))
        self.state: dict[str, Any] = {
            "total_events": 0,
            "warmed_up": False,
            "entities": {},
        }

    @staticmethod
    def entity(event: Event) -> str:
        for key in ("src_ip", "source_ip", "user", "host"):
            value = event.fields.get(key)
            if value not in (None, "", [], {}):
                return str(value)
        return ""

    def _bucket(self, timestamp: datetime) -> int:
        return int(timestamp.timestamp()) // self.bucket_seconds * self.bucket_seconds

    @staticmethod
    def _record() -> dict[str, Any]:
        return {"counts": {}, "known": False}

    def load_state(self, payload: dict[str, Any] | None) -> None:
        """Restore a baseline saved in SQLite."""
        if not isinstance(payload, dict):
            return
        entities: dict[str, Any] = {}
        for entity, raw in (payload.get("entities") or {}).items():
            counts = {
                int(bucket): int(count)
                for bucket, count in (raw.get("counts") or {}).items()
            }
            entities[str(entity)] = {
                "counts": dict(sorted(counts.items())[-MAX_BUCKETS_PER_ENTITY:]),
                "known": bool(raw.get("known", True)),
            }
        self.state = {
            "total_events": int(payload.get("total_events", 0)),
            "warmed_up": bool(payload.get("warmed_up", False)),
            "entities": entities,
        }

    def state_snapshot(self) -> dict[str, Any]:
        """Return a JSON-serializable baseline snapshot."""
        return {
            "total_events": self.state["total_events"],
            "warmed_up": self.state["warmed_up"],
            "entities": {
                entity: {
                    "counts": {str(bucket): count for bucket, count in record["counts"].items()},
                    "known": record["known"],
                }
                for entity, record in self.state["entities"].items()
            },
        }

    @staticmethod
    def _alert(rule_id: str, name: str, event: Event, entity: str,
               severity: str, description: str, score: float) -> Alert:
        return Alert(
            rule_id=rule_id,
            name=name,
            severity=severity,
            event=event,
            entity=entity,
            description=description,
            score=round(score, 2),
            tags=["statistical", "anomaly"],
        )

    def observe(self, events: list[Event]) -> list[Alert]:
        """Consume a batch of events; silent until the baseline is warm."""
        if not self.enabled or not events:
            return []
        alerts: list[Alert] = []
        for event in sorted(events, key=lambda item: item.timestamp):
            entity = self.entity(event)
            if not entity:
                continue
            already_warm = bool(self.state["warmed_up"])
            self.state["total_events"] += 1
            record = self.state["entities"].setdefault(entity, self._record())
            if not already_warm:
                record["known"] = True
            bucket = self._bucket(event.timestamp)
            counts = record["counts"]
            counts[bucket] = counts.get(bucket, 0) + 1
            if len(counts) > MAX_BUCKETS_PER_ENTITY + 16:
                record["counts"] = dict(
                    sorted(counts.items())[-MAX_BUCKETS_PER_ENTITY:]
                )
                counts = record["counts"]

            if self.state["total_events"] >= self.warmup_events:
                self.state["warmed_up"] = True

            if not self.state["warmed_up"]:
                continue  # warm-up: stay quiet to avoid first-run false positives

            if not record["known"]:
                record["known"] = True
                alerts.append(
                    self._alert(
                        "stat_new_entity",
                        "New entity observed",
                        event,
                        entity,
                        "WARNING",
                        f"First observation of entity '{entity}' after baseline warm-up.",
                        2.0,
                    )
                )

            if len(counts) < self.min_samples:
                continue
            baseline = [count for key, count in counts.items() if key < bucket]
            if len(baseline) < self.min_samples - 1:
                continue
            mean = statistics.fmean(baseline)
            deviation = statistics.pstdev(baseline)
            current = counts[bucket]
            if deviation > 0:
                zscore = (current - mean) / deviation
            elif current - mean >= max(3.0, self.zscore_threshold):
                zscore = float("inf")
            else:
                zscore = 0.0
            if zscore >= self.zscore_threshold:
                alerts.append(
                    self._alert(
                        "stat_zscore",
                        "Anomalous activity volume",
                        event,
                        entity,
                        "ERROR",
                        f"{current} events in one bucket for '{entity}' "
                        f"(baseline mean {mean:.2f}, z={zscore:.2f}).",
                        min(10.0, 3.0 + min(zscore, 7.0)),
                    )
                )
        return alerts
