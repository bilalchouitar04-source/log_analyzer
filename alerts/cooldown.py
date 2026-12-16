"""Per-rule, per-entity, and per-pair cooldowns that prevent alert bursts."""

from __future__ import annotations

from datetime import datetime

from core.models import severity_rank


class CooldownGuard:
    """Allows a dispatch when configured cooldown windows have elapsed."""

    def __init__(
        self,
        rule_seconds: int = 900,
        entity_seconds: int = 1800,
        pair_seconds: int = 0,
        allow_severity_escalation: bool = False,
    ):
        self.rule_seconds = max(0, int(rule_seconds))
        self.entity_seconds = max(0, int(entity_seconds))
        self.pair_seconds = max(0, int(pair_seconds))
        self.allow_severity_escalation = bool(allow_severity_escalation)
        self._last_rule: dict[str, datetime] = {}
        self._last_entity: dict[str, tuple[datetime, int]] = {}
        self._last_pair: dict[tuple[str, str], tuple[datetime, int]] = {}

    def allow(
        self,
        rule_id: str,
        entity: str,
        now: datetime | None = None,
        severity: str = "INFO",
    ) -> bool:
        moment = now or datetime.now()
        rank = severity_rank(severity)
        rule_key = str(rule_id)
        entity_key = str(entity)
        pair_key = (rule_key, entity_key)

        if self.rule_seconds > 0:
            last_rule = self._last_rule.get(rule_key)
            if last_rule is not None and (moment - last_rule).total_seconds() < self.rule_seconds:
                return False

        if self.entity_seconds > 0 and entity_key in self._last_entity:
            last_ent, last_rank = self._last_entity[entity_key]
            if (moment - last_ent).total_seconds() < self.entity_seconds:
                if not (self.allow_severity_escalation and rank > last_rank):
                    return False

        if self.pair_seconds > 0 and pair_key in self._last_pair:
            last_pair, last_rank = self._last_pair[pair_key]
            if (moment - last_pair).total_seconds() < self.pair_seconds:
                if not (self.allow_severity_escalation and rank > last_rank):
                    return False

        return True

    def record(
        self,
        rule_id: str,
        entity: str,
        now: datetime | None = None,
        severity: str = "INFO",
    ) -> None:
        moment = now or datetime.now()
        rank = severity_rank(severity)
        rule_key = str(rule_id)
        entity_key = str(entity)
        self._last_rule[rule_key] = moment
        self._last_entity[entity_key] = (moment, rank)
        self._last_pair[(rule_key, entity_key)] = (moment, rank)

    def check_and_record(
        self,
        rule_id: str,
        entity: str,
        now: datetime | None = None,
        severity: str = "INFO",
    ) -> bool:
        """Atomically test cooldowns and reserve the slots when allowed."""
        if not self.allow(rule_id, entity, now, severity=severity):
            return False
        self.record(rule_id, entity, now, severity=severity)
        return True
