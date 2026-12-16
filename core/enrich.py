"""IP classification, optional offline GeoIP lookup and severity scoring."""

from __future__ import annotations

import ipaddress
import logging
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

from .config import resolve_path
from .models import Alert, Event, severity_rank
from .parsers.base import extract_context_fields

logger = logging.getLogger(__name__)


class Enricher:
    """Adds context to events/alerts without any network side effects."""

    def __init__(self, config: dict):
        settings = config.get("enrichment", {})
        self.cache_size = max(1, int(settings.get("cache_size", 5000)))
        self.networks = [
            ipaddress.ip_network(str(item), strict=False)
            for item in settings.get("internal_networks", [])
        ]
        self.networks.extend(
            ipaddress.ip_network(item, strict=False)
            for item in ("::1/128", "fc00::/7", "fe80::/10")
        )
        self.weights = {
            str(key).upper(): int(value)
            for key, value in settings.get("severity_weights", {}).items()
        }
        self.reader: Any | None = None
        self._cache: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()
        database = str(settings.get("geoip_database") or "").strip()
        if database:
            path = resolve_path(Path(database))
            if path.is_file():
                try:
                    from geoip2.database import Reader

                    self.reader = Reader(str(path))
                    logger.info("GeoIP database loaded: %s", path)
                except Exception:
                    logger.warning("GeoIP database could not be opened: %s", path, exc_info=True)
            else:
                logger.warning("GeoIP database not found (continuing without it): %s", path)

    def ip_info(self, ip: str) -> dict[str, Any]:
        """Classify an IP and optionally enrich it from a local .mmdb file."""
        key = str(ip).strip()
        with self._lock:
            if key in self._cache:
                self._cache.move_to_end(key)
                return dict(self._cache[key])
        try:
            address = ipaddress.ip_address(key)
        except ValueError:
            return {"ip_class": "invalid", "country": "", "city": ""}

        # ``is_private`` also covers documentation ranges (203.0.113.0/24 etc.),
        # which are treated as public attacker addresses in our sample data.
        is_private = (
            any(address in network for network in self.networks)
            or address.is_loopback
            or address.is_link_local
            or address.is_unspecified
        )
        info: dict[str, Any] = {
            "ip_class": "private" if is_private else "public",
            "ip_version": f"IPv{address.version}",
            "network_scope": (
                "Loopback"
                if address.is_loopback
                else "Link-Local"
                if address.is_link_local
                else "Private LAN"
                if is_private
                else "Public Internet"
            ),
            "country": "",
            "city": "",
        }
        with self._lock:
            if self.reader is not None:
                try:
                    response = self.reader.city(str(address))
                    info["country"] = (response.country.names or {}).get("en", "") or response.country.iso_code or ""
                    info["city"] = (response.city.names or {}).get("en", "")
                except Exception as exc:
                    logger.debug("GeoIP lookup failed for %s: %s", key, exc)
            self._cache[key] = dict(info)
            if len(self._cache) > self.cache_size:
                self._cache.popitem(last=False)
        return dict(info)

    def enrich_event(self, event: Event) -> Event:
        """Attach IP context, extracted indicators, and a numeric severity score in-place."""
        if not event.src_ip:
            for key, value in extract_context_fields(event.message).items():
                event.fields.setdefault(key, value)
        ip = event.src_ip
        info = (
            self.ip_info(ip)
            if ip
            else {
                "ip_class": "local",
                "ip_version": "",
                "network_scope": "Local / Host",
                "country": "",
                "city": "",
            }
        )
        if ip and not event.fields.get("src_ip"):
            event.fields["src_ip"] = ip
        event.fields["src_ip_class"] = info["ip_class"]
        event.fields["ip_version"] = info.get("ip_version", "")
        event.fields["network_scope"] = info.get("network_scope", info["ip_class"])
        event.fields["src_country"] = info.get("country", "")
        event.fields["src_city"] = info.get("city", "")
        score = int(self.weights.get(event.severity.upper(), 0))
        risk_tags: list[str] = list(event.fields.get("attack_patterns") or [])
        if event.fields.get("attack_patterns"):
            score += 4
        if info["ip_class"] == "public":
            score += 1
            if "public_ip" not in risk_tags:
                risk_tags.append("public_ip")
        if event.user == "root" or event.fields.get("target_user") == "root":
            risk_tags.append("root_context")
        if risk_tags:
            event.fields["risk_tags"] = risk_tags
        event.fields["severity_score"] = score
        return event

    def enrich_alert(self, alert: Alert) -> Alert:
        """Raise alert scores using event context (private/public IP, attack patterns)."""
        event_score = int(alert.event.fields.get("severity_score", 0))
        bump = round(min(event_score, 12) / 10.0, 2)
        if alert.entity and alert.entity != "unknown":
            if self.ip_info(alert.entity).get("ip_class") == "public":
                bump += 0.5
        alert.score = round(alert.score + bump, 2)
        if alert.score >= 9 and severity_rank(alert.severity) < severity_rank("CRITICAL"):
            alert.severity = "CRITICAL"
        elif alert.score >= 6 and severity_rank(alert.severity) < severity_rank("ERROR"):
            alert.severity = "ERROR"
        return alert

    def close(self) -> None:
        if self.reader is not None:
            self.reader.close()
            self.reader = None
