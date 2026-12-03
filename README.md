# Multi-Source SOC Correlation Engine

A lab-oriented detection engineering project for correlating WAF, Windows, Linux,
Active Directory, firewall, IDS, application and database telemetry.

> Safety: run simulations only against systems you own or are explicitly authorized
> to test. The included sample data is synthetic. This repository is a starter
> implementation, not a production SIEM replacement.

## What is included

- Python correlation engine with threshold and ordered-stage correlation.
- Ten JSON correlation-rule definitions (`CE-01` through `CE-10`).
- Synthetic JSONL events, a CLI runner and a Streamlit dashboard.
- Unit tests for core correlation behavior.
- Schema validation for events and rules, strict ordered-stage handling and analyst triage fields.
- SOC dashboard with severity/status filters, search, charts, evidence review and JSON export.
- Scenario lab page with positive, negative, exact-window boundary and schema-validation checks for all rules.
- Ruff/mypy/pytest configuration and GitHub Actions quality checks.
- Example Wazuh, Sysmon, Suricata and ModSecurity integration notes/configuration.
- Architecture, event schema, validation and investigation documentation.

## Quick start

Requirements: Python 3.10+.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
streamlit run app.py
```

The dashboard loads the included sample events by default. You can upload JSONL
events, filter alerts by severity and download generated alerts as JSON. The
original CLI remains available:

```bash
python -m correlation_engine.cli --rules-dir rules --events samples/events.jsonl
python -m unittest discover -s tests -v
```

The CLI prints one JSON alert per line. Neither interface blocks hosts, disables accounts,
or take other containment actions.

## Event contract

Input is newline-delimited JSON (JSONL). Every event should contain at least:

```json
{
  "timestamp": "2026-11-16T10:30:00Z",
  "event_source": "windows_security",
  "event_type": "authentication_failure",
  "hostname": "WIN-02",
  "src_ip": "192.168.10.50",
  "username": "labuser",
  "action": "failure"
}
```

See `docs/EVENT_SCHEMA.md`.

## Professional development workflow

The project includes a documented architecture in `docs/ARCHITECTURE.md`, a
strict validator in `scripts/validate_rules.py`, and CI configuration in
`.github/workflows/ci.yml`. Run the local quality checks with:

```bash
python -m unittest discover -s tests -v
python scripts/validate_rules.py
python -m compileall -q app.py correlation_engine scripts
```

The dashboard's investigation status and analyst notes are session-scoped. A
production SOC deployment should persist them in an authenticated case or alert
database.

Open the dashboard's **Scenario lab** tab to run the built-in validation suite.
It currently covers 31 deterministic scenarios across CE-01 through CE-10.

## Rule semantics

Each rule contains:
- `group_by`: fields that must match across correlated events.
- `window_seconds`: maximum time span for the complete correlation.
- `stages`: ordered event filters.
- `threshold`: minimum matching events for a stage.
- `distinct_field`: optional field that must have a minimum number of unique values.
- `severity`, `mitre`, and investigation guidance.

The engine is intentionally transparent and batch-oriented for a first implementation.
For continuous production use, add persistent state, event-time watermarks,
deduplication, replay protection, monitoring, access control and durable storage.

## Repository map

See `docs/PROJECT_STRUCTURE.md` for the annotated file tree and `docs/ROADMAP.md`
for the build sequence.
