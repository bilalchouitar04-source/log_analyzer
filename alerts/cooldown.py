"""Per-rule and per-entity cooldowns that prevent alert bursts."""

from __future__ import annotations

from datetime import datetime


class CooldownGuard:
    """Allows a dispatch only when both cooldown windows have elapsed."""

    def __init__(self, rule_seconds: int = 900, entity_seconds: int = 1800):
        self.rule_seconds = max(0, int(rule_seconds))
        self.entity_seconds = max(0, int(entity_seconds))
        self._last_rule: dict[str, datetime] = {}
        self._last_entity: dict[str, datetime] = {}

    def allow(self, rule_id: str, entity: str, now: datetime | None = None) -> bool:
        moment = now or datetime.now()
        last_rule = self._last_rule.get(str(rule_id))
        last_entity = self._last_entity.get(str(entity))
        rule_ok = last_rule is None or (moment - last_rule).total_seconds() >= self.rule_seconds
        entity_ok = (
            last_entity is None
            or (moment - last_entity).total_seconds() >= self.entity_seconds
        )
        return rule_ok and entity_ok

    def record(self, rule_id: str, entity: str, now: datetime | None = None) -> None:
        moment = now or datetime.now()
        self._last_rule[str(rule_id)] = moment
        self._last_entity[str(entity)] = moment

    def check_and_record(
        self, rule_id: str, entity: str, now: datetime | None = None
    ) -> bool:
        """Atomically test cooldowns and reserve the slots when allowed."""
        if not self.allow(rule_id, entity, now):
            return False
        self.record(rule_id, entity, now)
        return True
