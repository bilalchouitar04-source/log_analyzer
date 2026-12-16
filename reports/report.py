"""Self-contained HTML, JSON, CSV report generators with optional Qt PDF export."""

from __future__ import annotations

import csv
import html
import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable

from core.models import Event, Incident

logger = logging.getLogger(__name__)
_QT_APP: Any | None = None

CSS = """
body { font-family: 'Segoe UI', Arial, sans-serif; margin: 0; background: #f4f6f8; color: #1f2933; }
header { background: linear-gradient(135deg, #0f172a, #1e293b); color: #fff; padding: 24px 32px; display: flex; align-items: center; gap: 16px; }
header h1 { margin: 0 0 6px; font-size: 26px; }
header p { margin: 0; color: #b9c6d8; }
main { max-width: 1200px; margin: 24px auto; padding: 0 24px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 16px; }
.card { background: #fff; border-radius: 8px; box-shadow: 0 1px 3px #d0d7de; padding: 16px 20px; min-width: 150px; }
.card strong { display: block; font-size: 28px; color: #2563eb; }
.card span { color: #64748b; font-size: 13px; }
.chips { display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }
.chip { background: #e2e8f0; color: #1e293b; border-radius: 999px; padding: 4px 10px; font-size: 12px; font-weight: 600; }
.badge { display: inline-block; background: #dbeafe; color: #1d4ed8; border-radius: 4px; padding: 1px 6px; font-size: 11px; margin-right: 4px; }
section { background: #fff; border-radius: 8px; padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 3px #d0d7de; }
h2 { margin-top: 0; color: #152238; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
th { background: #f1f5f9; }
.critical { color: #b91c1c; font-weight: 700; }
.error { color: #c2410c; font-weight: 600; }
.warning { color: #a16207; }
.notice { color: #1d4ed8; }
code { background: #f1f5f9; padding: 2px 4px; border-radius: 4px; word-break: break-all; }
.incident { border-left: 4px solid #2563eb; padding-left: 14px; margin-bottom: 22px; }
.meta { color: #64748b; font-size: 12px; }
.notes { background: #f8fafc; border-left: 3px solid #94a3b8; padding: 8px 10px; font-size: 13px; margin: 8px 0; }
footer { text-align: center; color: #64748b; padding: 20px; font-size: 12px; }
"""


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _severity_class(severity: str) -> str:
    return str(severity).lower()


class HTMLReportGenerator:
    """Writes standalone HTML, JSON, and CSV reports from incidents, events and metrics."""

    def __init__(self, output_dir: Path | str, config: dict | None = None):
        self.output_dir = Path(output_dir).expanduser()
        self.output_dir.mkdir(parents=True, exist_ok=True)
        settings = (config or {}).get("reports", {})
        self.title = str(settings.get("title", "Intelligent Log Analysis Report"))
        self.include_events = max(0, int(settings.get("include_events", 25)))

    def generate(
        self,
        incidents: Iterable[Incident],
        events: Iterable[Event] | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> Path:
        """Generate a timestamped HTML file and return its path."""
        incident_list = list(incidents)
        event_list = list(events or [])
        metrics = metrics or {}
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = self.output_dir / f"log_analysis_{stamp}.html"
        target.write_text(
            self.render(incident_list, event_list, metrics), encoding="utf-8"
        )
        logger.info("HTML report written: %s", target)
        return target

    def generate_json(
        self,
        incidents: Iterable[Incident],
        events: Iterable[Event] | None = None,
        metrics: dict[str, Any] | None = None,
    ) -> Path:
        """Export structured JSON report."""
        incident_list = list(incidents)
        event_list = list(events or [])[: self.include_events]
        metrics = metrics or {}
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = self.output_dir / f"log_analysis_{stamp}.json"
        payload = {
            "title": self.title,
            "generated_at": datetime.now().isoformat(),
            "metrics": metrics,
            "incidents": [
                {
                    "id": inc.id,
                    "title": inc.title,
                    "severity": inc.severity,
                    "status": inc.status,
                    "score": inc.score,
                    "first_seen": inc.first_seen.isoformat(),
                    "last_seen": inc.last_seen.isoformat(),
                    "entities": inc.entities,
                    "mitre": inc.mitre,
                    "notes": inc.notes,
                    "summary": inc.summary,
                    "alerts": [
                        {
                            "rule_id": a.rule_id,
                            "name": a.name,
                            "severity": a.severity,
                            "entity": a.entity,
                            "description": a.description,
                            "score": a.score,
                            "mitre": a.mitre,
                            "timestamp": (a.timestamp or a.event.timestamp).isoformat(),
                        }
                        for a in inc.alerts
                    ],
                }
                for inc in incident_list
            ],
            "recent_events": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "format": e.format,
                    "severity": e.severity,
                    "src_ip": e.src_ip,
                    "user": e.user,
                    "source": e.source,
                    "message": e.message,
                }
                for e in event_list
            ],
        }
        target.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        logger.info("JSON report written: %s", target)
        return target

    def generate_csv(self, incidents: Iterable[Incident]) -> Path:
        """Export incident summary rows as CSV."""
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = self.output_dir / f"log_analysis_{stamp}.csv"
        with target.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                [
                    "id",
                    "severity",
                    "status",
                    "title",
                    "first_seen",
                    "last_seen",
                    "entities",
                    "mitre",
                    "alert_count",
                    "score",
                    "notes",
                    "summary",
                ]
            )
            for inc in incidents:
                writer.writerow(
                    [
                        inc.id or "",
                        inc.severity,
                        inc.status,
                        inc.title,
                        inc.first_seen.isoformat(),
                        inc.last_seen.isoformat(),
                        "; ".join(inc.entities),
                        "; ".join(inc.mitre),
                        len(inc.alerts),
                        inc.score,
                        inc.notes,
                        inc.summary,
                    ]
                )
        logger.info("CSV report written: %s", target)
        return target

    def render(
        self,
        incidents: list[Incident],
        events: list[Event],
        metrics: dict[str, Any],
    ) -> str:
        """Render the complete HTML document."""
        cards = "".join(
            f'<div class="card"><strong>{_esc(value)}</strong><span>{_esc(label)}</span></div>'
            for label, value in (
                ("Events analyzed", metrics.get("events", len(events))),
                ("Incidents", metrics.get("incidents", len(incidents))),
                ("Open incidents", metrics.get("open_incidents", len(incidents))),
                ("Critical", metrics.get("critical_incidents", 0)),
                ("Alerts", metrics.get("alerts", sum(len(i.alerts) for i in incidents))),
                ("Sources", metrics.get("sources", "")),
            )
        )
        sev_map = metrics.get("severity_breakdown") or {}
        fmt_map = metrics.get("format_breakdown") or {}
        breakdown_html = ""
        if sev_map or fmt_map:
            sev_chips = "".join(
                f'<span class="chip {_severity_class(k)}">{_esc(k)}: {_esc(v)}</span>'
                for k, v in sorted(sev_map.items())
            )
            fmt_chips = "".join(
                f'<span class="chip">{_esc(k)}: {_esc(v)}</span>'
                for k, v in sorted(fmt_map.items())
            )
            breakdown_html = (
                f'<div class="chips">{sev_chips}</div>'
                f'<div class="chips">{fmt_chips}</div>'
            )

        incident_html = "".join(self._render_incident(item) for item in incidents)
        if not incident_html:
            incident_html = "<p>No incidents were detected.</p>"
        event_html = self._render_events(events[: self.include_events])
        entities = metrics.get("top_entities", [])
        entity_html = "".join(
            f"<tr><td><code>{_esc(entity)}</code></td><td>{_esc(count)}</td></tr>"
            for entity, count in entities
        ) or '<tr><td colspan="2">No alert entities recorded.</td></tr>'
        generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        logo_svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="44" height="44">'
            '<rect x="6" y="6" width="116" height="116" rx="26" fill="#0f172a" stroke="#38bdf8" stroke-width="5"/>'
            '<path d="M64 20 L98 34 V62 C98 84 82 101 64 108 C46 101 30 84 30 62 V34 Z" fill="#0b1220" stroke="#38bdf8" stroke-width="4"/>'
            '<polyline points="38,66 50,66 56,50 64,80 72,44 79,66 90,66" fill="none" stroke="#38bdf8" stroke-width="5" stroke-linecap="round" stroke-linejoin="round"/>'
            '</svg>'
        )
        return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{_esc(self.title)}</title><style>{CSS}</style></head>
<body><header>{logo_svg}<div><h1>{_esc(self.title)}</h1>
<p>Generated {_esc(generated)} | Intelligent Log Analysis Tool</p></div></header>
<main><section><h2>Summary</h2><div class="cards">{cards}</div>{breakdown_html}</section>
<section><h2>Incidents</h2>{incident_html}</section>
<section><h2>Top Entities</h2><table><thead><tr><th>Entity</th><th>Alerts</th></tr></thead>
<tbody>{entity_html}</tbody></table></section>
<section><h2>Recent Events</h2>{event_html}</section></main>
<footer>Generated locally by the Intelligent Log Analysis Tool.</footer></body></html>"""

    def _render_incident(self, incident: Incident) -> str:
        alerts = "".join(
            "<tr>"
            f"<td>{_esc((alert.timestamp or alert.event.timestamp).strftime('%Y-%m-%d %H:%M:%S'))}</td>"
            f"<td><code>{_esc(alert.rule_id)}</code></td>"
            f"<td class=\"{_severity_class(alert.severity)}\">{_esc(alert.severity)}</td>"
            f"<td>{_esc(alert.entity)}</td>"
            f"<td>{_esc(getattr(alert.event, 'src_ip', '') or '')}</td>"
            f"<td>{_esc(getattr(alert.event, 'user', '') or '')}</td>"
            f"<td>{_esc(alert.description)}</td>"
            f"<td>{_esc(alert.score)}</td></tr>"
            for alert in incident.alerts
        )
        mitre_html = "".join(
            f'<span class="badge">{_esc(tech)}</span>' for tech in getattr(incident, "mitre", [])
        )
        notes = getattr(incident, "notes", "")
        notes_html = f'<p class="notes"><b>Analyst notes:</b> {_esc(notes)}</p>' if notes else ""
        return f"""<div class="incident">
<h3>#{_esc(incident.id or '')} {_esc(incident.title)}
<span class="{_severity_class(incident.severity)}">[{_esc(incident.severity)}]</span> {mitre_html}</h3>
<p class="meta">{_esc(incident.first_seen.strftime('%Y-%m-%d %H:%M:%S'))} &rarr;
{_esc(incident.last_seen.strftime('%Y-%m-%d %H:%M:%S'))} &middot;
Entities: {_esc(', '.join(incident.entities))} &middot; Status: {_esc(incident.status)}
&middot; Score: {_esc(incident.score)}</p>
<p>{_esc(incident.summary)}</p>
{notes_html}
<table><thead><tr><th>Time</th><th>Rule</th><th>Severity</th><th>Entity</th><th>Src IP</th><th>User</th>
<th>Description</th><th>Score</th></tr></thead><tbody>{alerts}</tbody></table>
</div>"""

    def _render_events(self, events: list[Event]) -> str:
        if not events:
            return "<p>No events included.</p>"
        rows = "".join(
            "<tr>"
            f"<td>{_esc(event.timestamp.strftime('%Y-%m-%d %H:%M:%S'))}</td>"
            f"<td>{_esc(event.format)}</td>"
            f"<td class=\"{_severity_class(event.severity)}\">{_esc(event.severity)}</td>"
            f"<td>{_esc(getattr(event, 'src_ip', '') or '-')}</td>"
            f"<td>{_esc(getattr(event, 'network_scope', '') or getattr(event, 'ip_class', '') or 'Local')}</td>"
            f"<td>{_esc(getattr(event, 'user', '') or '-')}</td>"
            f"<td><code>{_esc(event.raw[:300])}</code></td></tr>"
            for event in events
        )
        return ("<table><thead><tr><th>Time</th><th>Format</th><th>Severity</th>"
                "<th>Source IP</th><th>IP Type</th><th>User</th><th>Raw event</th></tr></thead>"
                f"<tbody>{rows}</tbody></table>")


def generate_pdf(html_path: Path | str, pdf_path: Path | str) -> Path | None:
    """Convert an HTML report to PDF on the Qt GUI thread if available."""
    source = Path(html_path)
    target = Path(pdf_path)
    try:
        from PySide6.QtCore import QThread
        from PySide6.QtGui import QPageSize, QTextDocument
        from PySide6.QtPrintSupport import QPrinter
        from PySide6.QtWidgets import QApplication
    except Exception:
        logger.warning("PySide6 is unavailable; PDF export skipped")
        return None
    try:
        global _QT_APP
        app = QApplication.instance()
        if app is None:
            _QT_APP = QApplication([])
            app = _QT_APP
        elif QThread.currentThread() != app.thread():
            logger.warning("PDF export skipped: must run on the Qt GUI thread")
            return None
        printer = QPrinter(QPrinter.HighResolution)
        printer.setOutputFormat(QPrinter.PdfFormat)
        printer.setOutputFileName(str(target))
        printer.setPageSize(QPageSize(QPageSize.A4))
        document = QTextDocument()
        document.setHtml(source.read_text(encoding="utf-8"))
        document.print_(printer)
        logger.info("PDF report written: %s", target)
        return target
    except Exception:
        logger.warning("PDF export failed; HTML report is still available", exc_info=True)
        return None
