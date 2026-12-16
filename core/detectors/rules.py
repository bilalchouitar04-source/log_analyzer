"""YAML-driven rule detection (threshold groups and single-event signatures)."""

from __future__ import annotations

import logging
import re
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from ..config import resolve_path
from ..models import Alert, Event, severity_rank

logger = logging.getLogger(__name__)


def _get_field(event: Event, name: str) -> Any:
    if not name:
        return None
    if name.startswith("fields."):
        return event.fields.get(name[len("fields.") :])
    if name in event.fields:
        return event.fields[name]
    return getattr(event, name, None)


def _condition_matches(event: Event, condition: dict[str, Any]) -> bool:
    value = _get_field(event, str(condition.get("field", "")))
    if "exists" in condition:
        exists = value not in (None, "", [], {})
        return exists is bool(condition["exists"])
    if "equals" in condition:
        expected = condition["equals"]
        if isinstance(expected, (int, float)) and isinstance(value, (int, float, str)):
            try:
                return float(value) == float(expected)
            except (TypeError, ValueError):
                return False
        return str(value).strip().lower() == str(expected).strip().lower()
    if "not_equals" in condition:
        expected = condition["not_equals"]
        if isinstance(expected, (int, float)) and isinstance(value, (int, float, str)):
            try:
                return float(value) != float(expected)
            except (TypeError, ValueError):
                return True
        return str(value).strip().lower() != str(expected).strip().lower()
    if "in" in condition:
        return str(value).strip().lower() in {
            str(item).strip().lower() for item in condition["in"]
        }
    if "contains" in condition:
        needle = str(condition["contains"]).strip().lower()
        if isinstance(value, (list, tuple, set)):
            return any(str(item).strip().lower() == needle for item in value)
        return needle in str(value).lower()
    if "not_contains" in condition:
        needle = str(condition["not_contains"]).strip().lower()
        if isinstance(value, (list, tuple, set)):
            return all(str(item).strip().lower() != needle for item in value)
        return needle not in str(value).lower()
    if "startswith" in condition:
        prefix = str(condition["startswith"]).strip().lower()
        return str(value).strip().lower().startswith(prefix)
    if "regex" in condition:
        try:
            return re.search(str(condition["regex"]), str(value), re.I) is not None
        except re.error:
            logger.warning("Invalid rule regex: %s", condition["regex"])
            return False
    for key, comparator in (("gte", lambda a, b: a >= b), ("gt", lambda a, b: a > b),
                            ("lte", lambda a, b: a <= b), ("lt", lambda a, b: a < b)):
        if key in condition:
            try:
                return comparator(float(value), float(condition[key]))
            except (TypeError, ValueError):
                return False
    return False


def matches(event: Event, spec: dict[str, Any] | None) -> bool:
    """Evaluate a rule match spec with nested ``all``/``any``/``not`` groups."""
    if not spec:
        return False
    if "not" in spec:
        return not matches(event, spec["not"])
    if "all" in spec:
        return all(matches(event, item) for item in spec["all"])
    if "any" in spec:
        return any(matches(event, item) for item in spec["any"])
    return _condition_matches(event, spec)


class RuleDetector:
    """Loads rules from YAML and emits cooldown-guarded alerts."""

    def __init__(self, config: dict, rules_path: Path | None = None):
        detectors = config.get("detectors", {})
        self.enabled = bool(detectors.get("enabled", {}).get("rules", True))
        self.repeat_seconds = int(detectors.get("alert_repeat_seconds", 600))
        path = rules_path or resolve_path(
            detectors.get("rules_file", "rules/default_rules.yaml")
        )
        path = Path(path)
        payload: dict[str, Any] = {}
        try:
            with path.open("r", encoding="utf-8") as handle:
                payload = yaml.safe_load(handle) or {}
        except (OSError, yaml.YAMLError):
            logger.exception("Could not load rules from %s", path)
        self.defaults: dict[str, Any] = payload.get("defaults", {}) or {}
        self.rules: list[dict[str, Any]] = [
            rule
            for rule in payload.get("rules", []) or []
            if rule.get("id") and rule.get("enabled", True)
        ]
        self._windows: dict[str, dict[str, deque[tuple[datetime, str]]]] = {}
        self._last_alert: dict[str, dict[str, datetime]] = {}

    @staticmethod
    def _entity(event: Event, group_by: list[str]) -> str:
        for name in list(group_by or []) + ["src_ip", "user", "host"]:
            value = _get_field(event, name)
            if value not in (None, "", [], {}):
                return str(value)
        if event.source:
            return Path(event.source).name
        return "local"

    @staticmethod
    def _format(template: Any, **values: Any) -> str:
        try:
            return str(template).format(**values)
        except (KeyError, IndexError, ValueError):
            return str(template)

    def _alert(
        self, rule: dict[str, Any], event: Event, entity: str, count: int = 1
    ) -> Alert:
        values = {
            "entity": entity,
            "count": count,
            "message": event.message,
            "source": event.source,
        }
        severity = str(rule.get("severity", "WARNING")).upper()
        score = round(1.0 + severity_rank(severity) / 25.0 + min(count, 20) / 20.0, 2)
        return Alert(
            rule_id=str(rule["id"]),
            name=self._format(rule.get("title", rule.get("name", rule["id"])), **values),
            severity=severity,
            event=event,
            entity=entity,
            description=self._format(rule.get("description", ""), **values),
            score=score,
            tags=list(rule.get("tags", []) or []),
            mitre=list(rule.get("mitre", []) or []),
        )

    def _allowed(
        self, rule: dict[str, Any], rule_id: str, entity: str, when: datetime
    ) -> bool:
        repeat = int(
            rule.get("repeat_seconds", self.repeat_seconds)
        )
        last = self._last_alert.get(rule_id, {}).get(entity)
        return last is None or (when - last).total_seconds() >= repeat

    def _remember(self, rule_id: str, entity: str, when: datetime) -> None:
        self._last_alert.setdefault(rule_id, {})[entity] = when

    def _eligible(self, rule: dict[str, Any], event: Event) -> bool:
        formats = rule.get("formats")
        return not formats or event.format in formats

    def _evaluate_threshold(
        self, rule: dict[str, Any], events: list[Event]
    ) -> list[Alert]:
        rule_id = str(rule["id"])
        window = int(rule.get("window_seconds", self.defaults.get("window_seconds", 600)))
        threshold = max(1, int(rule.get("threshold", 1)))
        group_by = list(rule.get("group_by", ["src_ip"]) or [])
        distinct_field = str(rule.get("distinct_field", "") or "")
        alerts: list[Alert] = []
        for event in events:
            if not self._eligible(rule, event) or not matches(event, rule.get("match")):
                continue
            entity = self._entity(event, group_by)
            rule_windows = self._windows.setdefault(rule_id, {})
            bucket = rule_windows.setdefault(entity, deque())
            cutoff = event.timestamp - timedelta(seconds=window)
            if bucket and event.timestamp < bucket[-1][0]:
                bucket = deque(
                    item for item in bucket if cutoff <= item[0] <= event.timestamp
                )
                rule_windows[entity] = bucket
            else:
                while bucket and bucket[0][0] < cutoff:
                    bucket.popleft()
            distinct_val = str(_get_field(event, distinct_field) or "") if distinct_field else ""
            bucket.append((event.timestamp, distinct_val))
            metric_count = (
                len({val for _, val in bucket if val})
                if distinct_field
                else len(bucket)
            )
            if metric_count >= threshold and self._allowed(rule, rule_id, entity, event.timestamp):
                alerts.append(self._alert(rule, event, entity, metric_count))
                self._remember(rule_id, entity, event.timestamp)
        return alerts

    def _evaluate_single(self, rule: dict[str, Any], events: list[Event]) -> list[Alert]:
        rule_id = str(rule["id"])
        group_by = list(rule.get("group_by", ["src_ip"]) or [])
        alerts: list[Alert] = []
        for event in events:
            if not self._eligible(rule, event) or not matches(event, rule.get("match")):
                continue
            entity = self._entity(event, group_by)
            if self._allowed(rule, rule_id, entity, event.timestamp):
                alerts.append(self._alert(rule, event, entity))
                self._remember(rule_id, entity, event.timestamp)
        return alerts

    def evaluate(self, events: list[Event]) -> list[Alert]:
        """Return alerts for one batch; internal windows persist across batches."""
        if not self.enabled or not events:
            return []
        ordered = sorted(events, key=lambda event: event.timestamp)
        alerts: list[Alert] = []
        for rule in self.rules:
            if str(rule.get("type", "single")).lower() == "threshold_group":
                alerts.extend(self._evaluate_threshold(rule, ordered))
            else:
                alerts.extend(self._evaluate_single(rule, ordered))
        return sorted(alerts, key=lambda alert: (alert.timestamp or datetime.now()))
