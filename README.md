# Intelligent Log Analysis Tool

A local, privacy-preserving security log analyzer with multi-format parsing, rule + statistical + ML anomaly detection, incident correlation, SQLite FTS5 persistence, alert dispatch (Email, Telegram, Webhooks), HTML/JSON/CSV/PDF reporting, and both a PySide6 desktop GUI and headless CLI.

## Features

- **Smart File Ingestion (`core/ingest.py`)**:
  - Automatic log format detection (`auth`, `web`, `syslog`, `firewall`, `json`, `raw` fallback)
  - Directory exclusion for `.git`, `.venv`, `node_modules`, caches, and binary files
  - Byte-offset checkpoints, log rotation detection (size shrink & header fingerprint), and complete-line live tailing
- **Enrichment (`core/enrich.py`)**:
  - Private vs. public IP classification (IPv4 & IPv6)
  - Optional offline MaxMind GeoIP2 (`.mmdb`) city/country lookup
  - Severity scoring
- **3-Layer Detection (`core/detectors/`)**:
  - **YAML Rules**: Threshold groups, `distinct_field` cardinality rules (port scans, 404 scans), `all`/`any`/`not` logic, regex/numeric operators, and MITRE ATT&CK tags
  - **Statistical**: Per-entity rolling bucket z-score & new-entity detection with warm-up
  - **ML**: Isolation Forest anomaly detector (with pure-Python numeric fallback when `scikit-learn` is unavailable)
- **Incident Correlation & Triage (`core/correlator.py`, `core/storage.py`)**:
  - Groups related alerts by entity & time window, escalates incident titles on higher severity, persists analyst notes and triage status (`open`, `investigating`, `closed`, `false_positive`)
  - SQLite WAL storage with FTS5 full-text search
- **Alerting & Reporting (`alerts/`, `reports/`)**:
  - Cooldown-guarded SMTP Email, Telegram Bot, and Webhook (generic JSON / Slack / Discord) dispatchers with severity-escalation bypass
  - Standalone HTML, JSON, CSV, and optional Qt PDF reports

## Installation

```powershell
cd D:\bilal\projects\log_analyzer
uv venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Optional local configuration (git-ignored):

```powershell
Copy-Item config.local.yaml.example config.local.yaml
```

## Loading & Running the App

### Desktop GUI

```powershell
.\.venv\Scripts\python.exe app.py
```

If Windows Application Control blocks `.venv\Scripts\python.exe` (unsigned `uv` venv launcher), run with the signed Python executable directly (both `app.py` and `cli.py` automatically load `.venv\Lib\site-packages`):

```powershell
& "$env:APPDATA\uv\python\cpython-3.12-windows-x86_64-none\python.exe" app.py
```

### Headless CLI

```powershell
# Scan sample logs and generate an HTML report
.\.venv\Scripts\python.exe cli.py scan tests\sample_logs -r --reset --report html

# Watch a directory in real time and auto-dispatch alerts
.\.venv\Scripts\python.exe cli.py watch C:\logs -r --dispatch

# Check stored metrics and open incidents
.\.venv\Scripts\python.exe cli.py status

# Export JSON or CSV report
.\.venv\Scripts\python.exe cli.py report --format json

# Reset stored events, incidents, baselines, and file checkpoints
.\.venv\Scripts\python.exe cli.py reset-db --yes
```

*(You can also invoke CLI subcommands via `python app.py scan ...` or `python app.py status`.)*

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```
