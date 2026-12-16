"""Headless CLI entrypoint for scanning, live watching, reporting, and DB management."""

from __future__ import annotations

import argparse
import logging
import sys
import threading
import time
from pathlib import Path
from typing import Sequence

_VENV_SITE = Path(__file__).resolve().parent / ".venv" / "Lib" / "site-packages"
if _VENV_SITE.is_dir() and str(_VENV_SITE) not in sys.path:
    sys.path.insert(0, str(_VENV_SITE))

from alerts import AlertManager
from core.config import load_config, resolve_path
from core.correlator import Correlator
from core.detectors.ml import MlDetector
from core.detectors.rules import RuleDetector
from core.detectors.statistical import StatisticalDetector
from core.enrich import Enricher
from core.ingest import FileIngestor
from core.storage import Storage
from reports import HTMLReportGenerator, generate_pdf


def _configure_logging(config: dict, quiet: bool = False) -> None:
    settings = config.get("logging", {})
    level = logging.WARNING if quiet else getattr(
        logging, str(settings.get("level", "INFO")).upper(), logging.INFO
    )
    handlers: list[logging.Handler] = [logging.StreamHandler(sys.stdout)]
    log_file = settings.get("file")
    if log_file:
        path = resolve_path(str(log_file))
        path.parent.mkdir(parents=True, exist_ok=True)
        handlers.append(logging.FileHandler(path, encoding="utf-8"))
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=handlers,
        force=True,
    )


def _open_storage(config: dict, db_override: str | None = None) -> Storage:
    db_path = Path(db_override) if db_override else resolve_path(
        config.get("app", {}).get("db_path", "data/log_analyzer.db")
    )
    storage = Storage(db_path)
    storage.initialize()
    return storage


def _run_pipeline(
    events: list,
    storage: Storage,
    config: dict,
    *,
    dispatch: bool = False,
) -> tuple[int, int, int]:
    enricher = Enricher(config)
    correlator = Correlator(config)
    rule_detector = RuleDetector(config)
    stat_detector = StatisticalDetector(config)
    stat_detector.load_state(storage.get_baseline("statistical"))
    ml_detector = MlDetector(config)
    ml_detector.load_state(storage.get_baseline("ml"))

    try:
        for event in events:
            enricher.enrich_event(event)
        storage.save_events(events)

        alerts = list(rule_detector.evaluate(events))
        alerts.extend(stat_detector.observe(events))
        storage.set_baseline("statistical", stat_detector.state_snapshot())
        alerts.extend(ml_detector.observe(events))
        storage.set_baseline("ml", ml_detector.state_snapshot())

        for alert in alerts:
            enricher.enrich_alert(alert)

        open_incidents = storage.get_incidents(status="open", limit=500)
        incidents = correlator.correlate(alerts, open_incidents)
        for incident in incidents:
            storage.save_incident(incident)

        dispatched = 0
        if dispatch and alerts:
            manager = AlertManager(config)
            if manager.enabled:
                results = manager.dispatch(alerts, incidents)
                dispatched = sum(r.success for r in results)
        return len(alerts), len(incidents), dispatched
    finally:
        enricher.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="log-analyzer",
        description="Intelligent Log Analysis Tool — CLI & GUI security log analyzer.",
    )
    parser.add_argument("--config", help="Optional path to config.yaml")
    parser.add_argument("--db", help="Optional override for SQLite database path")
    parser.add_argument("--quiet", action="store_true", help="Only log warnings/errors")

    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan log files or folders")
    scan_p.add_argument("paths", nargs="+", help="Files or directories to analyze")
    scan_p.add_argument("-r", "--recursive", action="store_true", help="Recurse directories")
    scan_p.add_argument("--reset", action="store_true", help="Ignore stored byte offsets")
    scan_p.add_argument("--dispatch", action="store_true", help="Dispatch alerts if configured")
    scan_p.add_argument("--report", choices=["html", "json", "csv"], help="Export report after scan")

    watch_p = sub.add_parser("watch", help="Continuously tail files or folders")
    watch_p.add_argument("paths", nargs="+", help="Files or directories to watch")
    watch_p.add_argument("-r", "--recursive", action="store_true", help="Recurse directories")
    watch_p.add_argument("--dispatch", action="store_true", help="Dispatch alerts in real time")

    rep_p = sub.add_parser("report", help="Generate a report from stored data")
    rep_p.add_argument("--format", default="html", choices=["html", "json", "csv", "pdf"])

    sub.add_parser("status", help="Show stored metrics and open incidents")

    reset_p = sub.add_parser("reset-db", help="Clear all stored events, incidents, and checkpoints")
    reset_p.add_argument("-y", "--yes", action="store_true", help="Skip confirmation prompt")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = load_config(Path(args.config) if args.config else None)
    _configure_logging(config, quiet=args.quiet)
    storage = _open_storage(config, args.db)

    try:
        if args.command == "scan":
            ingestor = FileIngestor(storage, config)
            events = ingestor.scan(args.paths, recursive=args.recursive, reset=args.reset)
            alerts_n, inc_n, disp_n = _run_pipeline(
                events,
                storage,
                config,
                dispatch=args.dispatch or bool(config.get("alerts", {}).get("auto_dispatch")),
            )
            print(f"Scanned {len(events)} events -> {alerts_n} alerts, {inc_n} incidents (dispatched {disp_n}).")
            if args.report:
                _export_report(storage, config, args.report)
            return 0

        if args.command == "watch":
            ingestor = FileIngestor(storage, config)
            stop = threading.Event()
            auto = args.dispatch or bool(config.get("alerts", {}).get("auto_dispatch"))
            print("Watching log paths (Ctrl+C to stop)...")
            try:
                for batch in ingestor.tail(args.paths, stop, recursive=args.recursive):
                    alerts_n, inc_n, disp_n = _run_pipeline(batch, storage, config, dispatch=auto)
                    print(f"Batch: {len(batch)} events -> {alerts_n} alerts, {inc_n} incidents (dispatched {disp_n})")
            except KeyboardInterrupt:
                stop.set()
                print("\nWatch stopped.")
            return 0

        if args.command == "report":
            path = _export_report(storage, config, args.format)
            print(f"Report written: {path}")
            return 0

        if args.command == "status":
            m = storage.metrics()
            print(
                f"Events: {m['events']:,} | Incidents: {m['incidents']} "
                f"(open: {m['open_incidents']}, critical: {m['critical_incidents']}) | "
                f"Alerts: {m['alerts']} | Sources: {m['sources']}"
            )
            for inc in storage.get_incidents(limit=20):
                mitre = f" [{','.join(inc.mitre)}]" if inc.mitre else ""
                print(
                    f"  #{inc.id} [{inc.severity}] ({inc.status}) {inc.title}{mitre} "
                    f"— {len(inc.alerts)} alert(s), score={inc.score}"
                )
            return 0

        if args.command == "reset-db":
            if not args.yes:
                answer = input("Clear all events, incidents, baselines, and checkpoints? [y/N]: ").strip().lower()
                if answer not in {"y", "yes"}:
                    print("Aborted.")
                    return 1
            storage.clear_all()
            print("Database cleared.")
            return 0

        return 1
    finally:
        storage.close()


def _export_report(storage: Storage, config: dict, fmt: str) -> Path:
    incidents = storage.get_incidents(limit=500)
    events = storage.get_events(limit=300)
    metrics = dict(storage.metrics())
    metrics["top_entities"] = storage.top_entities()
    metrics["severity_breakdown"] = storage.severity_breakdown()
    metrics["format_breakdown"] = storage.format_breakdown()
    generator = HTMLReportGenerator(
        resolve_path(config.get("reports", {}).get("output_dir", "reports_output")),
        config,
    )
    if fmt == "json":
        return generator.generate_json(incidents, events, metrics)
    if fmt == "csv":
        return generator.generate_csv(incidents)
    html_path = generator.generate(incidents, events, metrics)
    if fmt == "pdf":
        pdf_path = generate_pdf(html_path, html_path.with_suffix(".pdf"))
        return pdf_path or html_path
    return html_path


if __name__ == "__main__":
    raise SystemExit(main())
