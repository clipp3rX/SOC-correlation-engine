"""Streamlit SOC triage dashboard for the correlation engine."""
from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import streamlit as st

from analytics.mitre import tactic_counts
from config.settings import load_settings
from auth.rbac import AuthenticatedUser, AuthorizationService
from auth.service import AuthenticationService
from correlation_engine.engine import CorrelationEngine
from correlation_engine.loader import load_events, load_rules
from correlation_engine.scenarios import run_scenario_suite
from assets.asset_manager import AssetManager
from database.factory import create_repository
from detection.rule_store import RuleStore
from evidence.integrity import evidence_sha256, verify_evidence
from normalization.event_schema import normalize_event
from reporting.exports import incident_csv, incident_pdf, metrics_pdf, records_csv, records_json
from threat_intel.reputation import ReputationService

ROOT = Path(__file__).parent
SETTINGS = load_settings(ROOT)
RULES_DIR = SETTINGS.rules_dir
SAMPLE_EVENTS = SETTINGS.sample_events
DATABASE_PATH = SETTINGS.database_path
STATUSES = ["new", "acknowledged", "investigating", "resolved", "false positive"]
INCIDENT_STATUSES = ["new", "open", "investigating", "escalated", "resolved", "closed"]
TIME_RANGES = ["All available", "Last 15 minutes", "Last hour", "Last 6 hours", "Last 24 hours", "Last 7 days", "Last 30 days", "Custom"]
VIEWS = [
    "SOC Command Center", "Live Security Monitoring", "Security Event Explorer",
    "Alert Management", "Incident Management", "Investigation Workspace",
    "Detection Engineering Lab", "MITRE ATT&CK Coverage", "Threat Intelligence",
    "Asset Inventory", "SOC Analytics", "Integration Management", "System Health",
    "Administration", "Sample example",
]


@st.cache_data
def load_rule_catalog() -> list[dict[str, Any]]:
    return load_rules(RULES_DIR)


@st.cache_data
def load_sample_events() -> list[dict[str, Any]]:
    return load_events(SAMPLE_EVENTS)


def get_repository() -> Any:
    return create_repository(database_path=DATABASE_PATH, database_url=SETTINGS.database_url)


def load_effective_rules(repository: Any) -> list[dict[str, Any]]:
    """Use canonical JSON rules plus explicit, versioned database overrides."""
    return RuleStore(repository).apply_overrides(load_rule_catalog())


def current_user() -> AuthenticatedUser | None:
    stored = st.session_state.get("auth_user")
    if isinstance(stored, AuthenticatedUser):
        return stored
    if SETTINGS.offline_mode:
        return AuthenticatedUser("offline-analyst", "SOC Analyst L1")
    return None


def require_permission(permission: str) -> AuthenticatedUser | None:
    user = current_user()
    if user is None:
        st.warning("Sign in through Administration before changing persisted records.", title="Authentication required")
        return None
    try:
        AuthorizationService().require(user, permission)
    except PermissionError as exc:
        st.error(str(exc), title="Permission denied")
        return None
    return user


def parse_uploaded_events(raw: bytes, filename: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line_number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{filename}:{line_number}: invalid JSON: {exc}") from exc
        if not isinstance(event, dict):
            raise ValueError(f"{filename}:{line_number}: event must be a JSON object")
        events.append(event)
    from correlation_engine.schema import validate_events
    return validate_events(events)


def alert_rows(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {"Rule": a["rule_id"], "Detection": a["rule_name"], "Severity": a["severity"], "Risk": a.get("risk_score", "N/A"),
         "Status": a.get("status", "new"), "Confidence": a["confidence"],
         "Evidence": a["evidence_count"], "First seen": a["first_seen"], "Last seen": a["last_seen"]}
        for a in alerts
    ]


def initialise_state(alerts: list[dict[str, Any]]) -> None:
    st.session_state.setdefault("alert_status", {})
    st.session_state.setdefault("alert_notes", {})
    for alert in alerts:
        alert_id = alert["alert_id"]
        st.session_state["alert_status"].setdefault(alert_id, alert.get("status", "new"))
        st.session_state["alert_notes"].setdefault(alert_id, alert.get("analyst_notes", ""))


def apply_triage_state(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    for alert in alerts:
        alert_id = alert["alert_id"]
        alert["status"] = st.session_state["alert_status"].get(alert_id, "new")
        alert["analyst_notes"] = st.session_state["alert_notes"].get(alert_id, "")
    return alerts


def _json_column(value: Any, default: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str) or not value:
        return default
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return default


def _event_display(row: dict[str, Any]) -> dict[str, Any]:
    displayed = dict(row)
    displayed["raw_event"] = _json_column(row.get("raw_event"), row.get("raw_event", {}))
    return displayed


def _alert_display(row: dict[str, Any]) -> dict[str, Any]:
    evidence = _json_column(row.get("evidence"), [])
    mitre = _json_column(row.get("mitre"), [])
    risk_factors = _json_column(row.get("risk_factors"), {})
    investigation = _json_column(row.get("investigation"), [])
    recommended_actions = _json_column(row.get("recommended_actions"), [])
    displayed = dict(row)
    displayed["evidence"] = evidence
    displayed["mitre"] = mitre
    displayed["risk_factors"] = risk_factors
    displayed["investigation"] = investigation if isinstance(investigation, list) else []
    displayed["recommended_actions"] = recommended_actions if isinstance(recommended_actions, list) else []
    displayed["evidence_count"] = len(evidence) if isinstance(evidence, list) else 0
    displayed["risk_score"] = row.get("risk_score") if row.get("risk_score") is not None else "N/A"
    return displayed


def _time_bounds(selection: str, custom_start: Any = None, custom_end: Any = None) -> tuple[str | None, str | None]:
    if selection == "All available":
        return None, None
    if selection == "Custom":
        start = custom_start.isoformat() + "Z" if custom_start else None
        end = custom_end.isoformat() + "Z" if custom_end else None
        return start, end
    minutes = {
        "Last 15 minutes": 15,
        "Last hour": 60,
        "Last 6 hours": 360,
        "Last 24 hours": 1440,
        "Last 7 days": 10080,
        "Last 30 days": 43200,
    }.get(selection)
    if minutes is None:
        return None, None
    now = datetime.now(timezone.utc)
    return (now - timedelta(minutes=minutes)).isoformat().replace("+00:00", "Z"), now.isoformat().replace("+00:00", "Z")


def _page_selector(label: str, total: int, page_size: int, *, key: str) -> tuple[int, int]:
    pages = max(1, (total + page_size - 1) // page_size)
    page = st.number_input(label, min_value=1, max_value=pages, value=1, step=1, key=key)
    return int(page), (int(page) - 1) * page_size


def sample_example_events() -> list[dict[str, Any]]:
    """Return a small, explainable sequence for the dashboard example page."""
    base = "2026-01-01T10:00:{second:02d}Z"
    failures = [
        {"timestamp": base.format(second=second), "event_source": "windows_security",
         "event_type": "authentication_failure", "hostname": "WIN-EXAMPLE-01",
         "src_ip": "192.0.2.50", "username": "admin", "action": "failure"}
        for second in range(0, 50, 10)
    ]
    failures.append({"timestamp": "2026-01-01T10:01:00Z", "event_source": "windows_security",
                     "event_type": "authentication_success", "hostname": "WIN-EXAMPLE-01",
                     "src_ip": "192.0.2.50", "username": "admin", "action": "success"})
    return failures


def render_sample_example(rules: list[dict[str, Any]]) -> None:
    st.header("Sample detection example")
    st.caption("This example replays synthetic authentication events through the real CE-04 rule.")
    rule = next((item for item in rules if item["id"] == "CE-04"), None)
    if rule is None:
        st.error("CE-04 is not available in the loaded rule catalog.", title="Example unavailable")
        return
    events = sample_example_events()
    st.subheader("1. Input events")
    st.write("Five failed logins for the same account and source IP are followed by a successful login within the rule window.")
    st.dataframe(events, width="stretch", hide_index=True)
    st.subheader("2. Detection rule")
    st.json(rule)
    alerts = CorrelationEngine([rule]).run(events)
    st.subheader("3. Generated alert")
    if alerts:
        alert = alerts[0]
        st.success(f"{alert['rule_id']} generated one {alert['severity']} alert.", title="Detection succeeded")
        st.json({key: value for key, value in alert.items() if key != "evidence"})
        st.write("**Evidence selected by the engine**")
        st.dataframe(alert["evidence"], width="stretch", hide_index=True)
    else:
        st.warning("The sample did not generate an alert.", title="No detection")


def render_operational_page(view: str, events: list[dict[str, Any]], alerts: list[dict[str, Any]], rules: list[dict[str, Any]], repository: SQLiteRepository, filters: dict[str, Any]) -> None:
    """Render operational workspaces from paginated, persisted records."""
    st.header(view)
    page_size = filters["page_size"]
    start_time, end_time = filters["start_time"], filters["end_time"]

    if view in {"Live Security Monitoring", "Security Event Explorer"}:
        auto_refresh = False
        refresh_seconds = 15
        if view == "Live Security Monitoring":
            auto_refresh = st.toggle("Auto-refresh monitoring", value=False, key="live_auto_refresh")
            refresh_seconds = st.slider("Refresh interval (seconds)", min_value=5, max_value=120, value=15, step=5, key="live_refresh_seconds")
            if st.button("Refresh now", key="live_refresh_now"):
                st.rerun()

        def render_event_table() -> None:
            query = st.text_input("Search events", value=filters.get("search") or "", placeholder="IP, hostname, username, event type", key=f"{view}_event_query")
            event_filters = {
                "query": query or None, "source": filters.get("source"), "event_category": filters.get("event_category"),
                "hostname": filters.get("hostname"), "source_ip": filters.get("source_ip"),
                "username": filters.get("username"), "start_time": start_time, "end_time": end_time,
            }
            total = repository.count_events(**event_filters)
            page, offset = _page_selector("Event page", total, page_size, key=f"{view}_event_page")
            rows = repository.query_events(**event_filters, limit=page_size, offset=offset)
            st.metric("Matching persisted events", total, border=True)
            st.dataframe([_event_display(row) for row in rows], width="stretch", hide_index=True, alt="Persisted normalized security events")
            st.download_button("Export events as JSON", records_json(_event_display(row) for row in rows), file_name="security-events.json", mime="application/json", key=f"{view}_events_json")
            st.download_button("Export events as CSV", records_csv(_event_display(row) for row in rows), file_name="security-events.csv", mime="text/csv", key=f"{view}_events_csv")
            if rows:
                selected_id = st.selectbox("Inspect event", [row["event_id"] for row in rows], key=f"{view}_selected_event")
                selected = next(row for row in rows if row["event_id"] == selected_id)
                with st.expander("Normalized event and raw evidence", expanded=True):
                    st.json(_event_display(selected))
                    related = repository.query_alerts(query=selected_id, limit=page_size)
                    st.caption(f"Associated persisted alerts: {len(related)} (matched by exact event identifier in stored evidence).")
                    if related:
                        st.dataframe([_alert_display(row) for row in related], width="stretch", hide_index=True)

        if view == "Live Security Monitoring" and auto_refresh:
            st.fragment(run_every=f"{refresh_seconds}s")(render_event_table)()
        else:
            render_event_table()
        return

    if view == "Alert Management":
        alert_filters = {
            "query": filters.get("search"), "severity": filters.get("severity"), "status": filters.get("status"),
            "rule_id": filters.get("rule_id"), "source_ip": filters.get("source_ip"),
            "analyst": filters.get("analyst"), "mitre_technique": filters.get("mitre_technique"), "min_risk": filters.get("min_risk"),
            "start_time": start_time, "end_time": end_time,
        }
        total = repository.count_alerts(**alert_filters)
        page, offset = _page_selector("Alert page", total, page_size, key="alert_page")
        rows = repository.query_alerts(**alert_filters, limit=page_size, offset=offset)
        st.metric("Matching persisted alerts", total, border=True)
        st.dataframe([
            {"Alert": row["alert_id"], "Rule": row["rule_id"], "Severity": row["severity"], "Risk": row.get("risk_score") or "N/A", "Status": row["status"], "Analyst": row.get("analyst") or "Unassigned", "Evidence": len(_json_column(row.get("evidence"), []))}
            for row in rows
        ], width="stretch", hide_index=True, alt="Persisted alert management table")
        with st.expander("Configure alert suppression"):
            suppression_rule = st.selectbox("Suppress rule (optional)", ["Any rule"] + [rule["id"] for rule in rules], key="suppression_rule")
            suppression_ip = st.text_input("Suppress source IP (optional)", key="suppression_ip")
            suppression_expiry = st.text_input("Expires at (ISO-8601, optional)", placeholder="2026-12-31T23:59:59Z", key="suppression_expiry")
            suppression_reason = st.text_input("Suppression reason", key="suppression_reason")
            if st.button("Create suppression", key="create_suppression"):
                actor = require_permission("triage")
                if actor:
                    try:
                        repository.create_alert_suppression(rule_id=None if suppression_rule == "Any rule" else suppression_rule, source_ip=suppression_ip or None, expires_at=suppression_expiry or None, reason=suppression_reason, owner=actor.username)
                        st.success("Alert suppression saved and will be applied before new alerts are persisted.", title="Suppression configured")
                    except ValueError as exc:
                        st.error(str(exc), title="Invalid suppression")
            suppressions = repository.list_alert_suppressions(limit=page_size)
            if suppressions:
                st.dataframe(suppressions, width="stretch", hide_index=True)
        if not rows:
            st.info("No persisted alerts match the current filters.", title="Alert queue empty")
            return
        bulk_ids = st.multiselect("Bulk-select alerts", [row["alert_id"] for row in rows], key="bulk_alert_ids")
        bulk_status = st.selectbox("Bulk status", STATUSES + ["closed"], key="bulk_alert_status")
        if st.button("Apply bulk status", key="apply_bulk_alert_status") and bulk_ids:
            actor = require_permission("triage")
            if actor:
                repository.bulk_update_alerts(bulk_ids, status=bulk_status, actor=actor.username)
                st.success(f"Updated {len(bulk_ids)} alert(s).", title="Bulk triage complete")
        selected_id = st.selectbox("Alert to triage", [row["alert_id"] for row in rows], key="triage_alert_id")
        selected = repository.get_alert(selected_id) or next(row for row in rows if row["alert_id"] == selected_id)
        evidence = _json_column(selected.get("evidence"), [])
        selected_display = _alert_display(selected)
        with st.expander(f"Alert details: {selected_id}", expanded=True):
            st.json({key: value for key, value in selected_display.items() if key not in {"evidence", "mitre", "investigation", "recommended_actions", "risk_factors"}})
            st.subheader("Detection explanation")
            st.write(selected_display.get("description") or "No rule description was stored for this alert.")
            st.caption(selected_display.get("risk_explanation") or "Risk explanation unavailable.")
            st.json(selected_display.get("risk_factors") or {})
            st.write("**MITRE mapping**")
            st.json(_json_column(selected.get("mitre"), []))
            st.write("**Investigation guidance**")
            investigation = selected_display.get("investigation") or []
            st.markdown("\n".join(f"- {item}" for item in investigation) if investigation else "No investigation guidance was stored.")
            recommended_actions = selected_display.get("recommended_actions") or []
            if recommended_actions:
                st.write("**Recommended actions**")
                st.markdown("\n".join(f"- {item}" for item in recommended_actions))
            st.write("**Supporting evidence**")
            st.dataframe(evidence if isinstance(evidence, list) else [], width="stretch", hide_index=True)
            status = st.selectbox("Status", STATUSES + (["closed"] if "closed" not in STATUSES else []), index=(STATUSES + (["closed"] if "closed" not in STATUSES else [])).index(selected.get("status", "new")) if selected.get("status", "new") in STATUSES + ["closed"] else 0, key="triage_status")
            analyst = st.text_input("Assigned analyst", value=selected.get("analyst") or "", key="triage_analyst")
            priority = st.selectbox("Priority", ["low", "normal", "high", "urgent"], index=["low", "normal", "high", "urgent"].index(selected.get("priority") or "normal"), key="triage_priority")
            notes = st.text_area("Analyst notes", value=selected.get("analyst_notes") or "", key="triage_notes")
            if st.button("Save alert triage", key="save_alert_triage"):
                actor = require_permission("triage")
                if actor:
                    repository.update_alert(selected_id, status=status, analyst=analyst or None, notes=notes, priority=priority, actor=actor.username)
                    st.success(f"Saved triage changes for {selected_id}.", title="Alert updated")
            stored_hash = selected.get("evidence_hash") or evidence_sha256(evidence)
            st.caption(f"Evidence SHA-256: `{stored_hash}` · verification: {'passed' if verify_evidence(evidence, stored_hash) else 'failed'}")
            st.download_button("Export alert evidence (JSON)", records_json(evidence if isinstance(evidence, list) else [evidence]), file_name=f"{selected_id}-evidence.json", mime="application/json", key="alert_evidence_json")
            st.download_button("Export alert evidence (CSV)", records_csv(evidence if isinstance(evidence, list) else [evidence]), file_name=f"{selected_id}-evidence.csv", mime="text/csv", key="alert_evidence_csv")
            history = repository.list_alert_history(selected_id)
            if history:
                st.write("**Alert history**")
                st.dataframe(history, width="stretch", hide_index=True)
            incident_title = st.text_input("New incident title", value=selected.get("rule_name") or "Security incident", key="alert_incident_title")
            if st.button("Create incident from alert", key="alert_create_incident"):
                actor = require_permission("incident.write")
                if actor:
                    incident_id = repository.create_incident(incident_title, selected.get("severity", "medium"), analyst=analyst or actor.username)
                    repository.link_alert(incident_id, selected_id)
                    st.success(f"Incident INC-{incident_id:04d} created and linked.", title="Incident created")
            existing_incidents = repository.query_incidents(limit=page_size)
            if existing_incidents:
                target_incident = st.selectbox("Link to existing incident", [incident["incident_id"] for incident in existing_incidents], format_func=lambda value: f"INC-{value:04d}", key="link_existing_incident")
                if st.button("Link alert to incident", key="link_existing_incident_button"):
                    actor = require_permission("incident.write")
                    if actor:
                        repository.link_alert(target_incident, selected_id)
                        st.success(f"Linked {selected_id} to INC-{target_incident:04d}.", title="Incident association updated")
        return

    if view == "Incident Management":
        incidents = repository.query_incidents(limit=page_size, offset=0)
        total_incidents = repository.count_incidents()
        st.metric("Persisted incidents", total_incidents, border=True)
        available_alerts = repository.query_alerts(limit=page_size)
        if available_alerts:
            selected_alert_id = st.selectbox("Alert to attach to a new incident", [row["alert_id"] for row in available_alerts], key="incident_alert_id")
            selected_alert = next(row for row in available_alerts if row["alert_id"] == selected_alert_id)
            title = st.text_input("Incident title", value=selected_alert["rule_name"], key="incident_title")
            analyst = st.text_input("Assigned analyst", key="incident_analyst")
            tags = st.text_input("Tags (comma separated)", key="incident_tags")
            if st.button("Create incident from alert", key="create_incident"):
                actor = require_permission("incident.write")
                if actor:
                    incident_id = repository.create_incident(title or selected_alert["rule_name"], selected_alert["severity"], analyst=analyst or actor.username, tags=[tag.strip() for tag in tags.split(",") if tag.strip()])
                    repository.link_alert(incident_id, selected_alert_id)
                    st.success(f"Incident INC-{incident_id:04d} created and linked to {selected_alert_id}.", title="Incident created")
                    incidents = repository.query_incidents(limit=page_size)
        if not incidents:
            st.info("Create an incident from an alert to begin the investigation lifecycle.", title="No incidents yet")
            return
        st.dataframe(incidents, width="stretch", hide_index=True, alt="Persisted incident queue")
        selected_incident_id = st.selectbox("Incident to update", [incident["incident_id"] for incident in incidents], format_func=lambda value: f"INC-{value:04d}", key="incident_id")
        selected_incident = next(incident for incident in incidents if incident["incident_id"] == selected_incident_id)
        incident_status = st.selectbox("Incident status", INCIDENT_STATUSES, index=INCIDENT_STATUSES.index(selected_incident.get("status", "new")), key="incident_status")
        incident_analyst = st.text_input("Incident analyst", value=selected_incident.get("assigned_analyst") or "", key="incident_update_analyst")
        resolution = st.text_area("Resolution summary", value=selected_incident.get("resolution_summary") or "", key="incident_resolution")
        incident_tags = st.text_input("Incident tags", value=", ".join(_json_column(selected_incident.get("tags"), [])), key="incident_update_tags")
        evidence_refs = st.text_area("Evidence references (one per line)", value="\n".join(_json_column(selected_incident.get("evidence_refs"), [])), key="incident_evidence_refs")
        if st.button("Save incident update", key="save_incident_update"):
            actor = require_permission("incident.write")
            if actor:
                repository.update_incident(selected_incident_id, status=incident_status, analyst=incident_analyst or actor.username, resolution=resolution or None, tags=[tag.strip() for tag in incident_tags.split(",") if tag.strip()], evidence_refs=[ref.strip() for ref in evidence_refs.splitlines() if ref.strip()], actor=actor.username)
                st.success(f"Updated INC-{selected_incident_id:04d}.", title="Incident updated")
        note = st.text_input("Add investigation note", key="incident_note")
        if st.button("Add note", key="add_incident_note") and note.strip():
            actor = require_permission("incident.write")
            if actor:
                repository.add_incident_note(selected_incident_id, note.strip(), author=actor.username)
                st.success("Investigation note added.", title="Timeline updated")
        report = repository.incident_report(selected_incident_id)
        st.download_button("Download incident JSON", json.dumps(report, indent=2, default=str), file_name=f"incident-{selected_incident_id}.json", mime="application/json", key="download_incident_report_json")
        st.download_button("Download incident CSV", incident_csv(report), file_name=f"incident-{selected_incident_id}.csv", mime="text/csv", key="download_incident_report_csv")
        st.download_button("Download incident PDF", incident_pdf(report), file_name=f"incident-{selected_incident_id}.pdf", mime="application/pdf", key="download_incident_report_pdf")
        with st.expander("Incident timeline and evidence", expanded=True):
            st.dataframe(report["timeline"], width="stretch", hide_index=True)
            st.dataframe(report["alerts"], width="stretch", hide_index=True)
        return

    if view == "Investigation Workspace":
        query = st.text_input("Investigate IP, username, hostname, file hash, alert ID, or incident ID", value=filters.get("search") or "", key="investigation_query")
        if not query:
            st.info("Enter an indicator to search persisted events, alerts, incidents, and assets.", title="Investigation search")
            return
        results = repository.global_search(query, limit=page_size)
        with st.container(horizontal=True):
            st.metric("Related events", len(results["events"]), border=True)
            st.metric("Related alerts", len(results["alerts"]), border=True)
            st.metric("Related incidents", len(results["incidents"]), border=True)
            st.metric("Related assets", len(results["assets"]), border=True)
        for kind in ("events", "alerts", "incidents", "assets"):
            if results[kind]:
                st.subheader(kind.title())
                st.dataframe([_event_display(row) if kind == "events" else _alert_display(row) if kind == "alerts" else row for row in results[kind]], width="stretch", hide_index=True)
                st.caption("Relationship reason: the indicator matched a persisted searchable field or raw evidence in this record; no inferred relationship is added.")
        return

    if view == "Detection Engineering Lab":
        st.write("Rules and scenarios are evaluated by the real correlation engine; unsupported definitions fail validation.")
        st.dataframe([{"Rule": rule["id"], "Name": rule["name"], "Severity": rule["severity"], "Enabled": rule.get("enabled", True), "Window (s)": rule["window_seconds"]} for rule in rules], width="stretch", hide_index=True, alt="Detection rule catalog")
        selected_rule_id = st.selectbox("Inspect rule", [rule["id"] for rule in rules], key="lab_rule")
        selected_rule = next(rule for rule in rules if rule["id"] == selected_rule_id)
        current_enabled = bool(selected_rule.get("enabled", True))
        edited_rule = st.text_area("Rule JSON (save creates a new version)", value=json.dumps(selected_rule, indent=2), height=360, key="lab_rule_json")
        enabled = st.checkbox("Rule enabled", value=current_enabled, key="lab_rule_enabled")
        author = st.text_input("Revision author", value="offline-analyst", key="lab_rule_author")
        if st.button("Validate and save new rule version", key="save_rule_version"):
            try:
                candidate = json.loads(edited_rule)
                if not isinstance(candidate, dict):
                    raise ValueError("rule JSON must be an object")
                candidate["enabled"] = enabled
                actor = require_permission("rule.write")
                if actor:
                    version = RuleStore(repository).save(candidate, author=author or actor.username)
                    st.success(f"Saved {candidate['id']} version {version}; the change is durable and prior versions remain available.", title="Rule version saved")
                    st.rerun()
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                st.error(str(exc), title="Rule validation failed")
        versions = RuleStore(repository).versions(selected_rule_id)
        if versions:
            st.subheader("Version history")
            st.dataframe([{"Version": row["version"], "Author": row.get("author") or "unknown", "Enabled": bool(row["enabled"]), "Created": row["created_at"]} for row in versions], width="stretch", hide_index=True)
        performance = st.session_state.get("rule_performance", {}).get(selected_rule_id)
        if performance:
            st.subheader("Last replay performance")
            st.json(performance)
        all_performance = st.session_state.get("rule_performance", {})
        if all_performance:
            performance_rows = [{"Rule": rule_id, **stats} for rule_id, stats in all_performance.items()]
            st.download_button("Export detection performance JSON", records_json(performance_rows), file_name="detection-performance.json", mime="application/json", key="detection_performance_json")
            st.download_button("Export detection performance CSV", records_csv(performance_rows), file_name="detection-performance.csv", mime="text/csv", key="detection_performance_csv")
        if st.button("Run full scenario suite", key="run_lab_scenarios"):
            results = run_scenario_suite(rules)
            actor = require_permission("read")
            if actor:
                repository.save_scenario_results(results, actor=actor.username)
            st.write(f"{sum(result['passed'] for result in results)} of {len(results)} scenarios passed.")
            st.dataframe([{"Scenario": result["name"], "Result": "PASS" if result["passed"] else "FAIL", "Expected": result["expected"], "Actual": result["actual"]} for result in results], width="stretch", hide_index=True)
        return

    if view == "MITRE ATT&CK Coverage":
        scenario_results = repository.list_scenario_runs(limit=1000)
        coverage = []
        for rule in rules:
            rule_scenarios = [result for result in scenario_results if result["rule_id"] == rule["id"]]
            passed = any(result["passed"] and result["expected"] == "1" for result in rule_scenarios)
            persisted_alerts = repository.count_alerts(rule_id=rule["id"])
            for technique in rule.get("mitre", []):
                coverage.append({"Technique": technique.get("id"), "Name": technique.get("name"), "Rule": rule["id"], "Rule mapped": "Yes", "Alerts observed": persisted_alerts, "Scenario detected": "Yes" if passed else "No", "Coverage state": "detected" if persisted_alerts or passed else "mapped only"})
        st.dataframe(coverage, width="stretch", hide_index=True, alt="MITRE ATT&CK coverage")
        st.caption("Rule-mapped, observed-alert, and persisted scenario-test states are shown separately; run and persist the scenario suite to populate test coverage.")
        return

    if view == "Threat Intelligence":
        indicator = st.text_input("IP address, domain, or file hash", key="intel_indicator")
        indicator_type = st.selectbox("Indicator type", ["ip", "domain", "hash"], key="intel_type")
        if indicator:
            result = ReputationService().lookup(indicator.strip(), indicator_type)
            st.json(result.__dict__)
            matches = repository.global_search(indicator.strip(), limit=page_size)
            st.caption("Related records are exact persisted search matches. External lookups remain disabled unless a provider is explicitly configured.")
            st.write({key: len(value) for key, value in matches.items()})
        else:
            st.info("Enter an indicator for an offline-safe reputation check.", title="Threat intelligence")
        return

    if view == "Asset Inventory":
        asset_query = st.text_input("Search assets", key="asset_query")
        assets = repository.query_assets(query=asset_query or None, limit=page_size)
        st.dataframe(assets, width="stretch", hide_index=True, alt="Persisted asset inventory")
        with st.expander("Add or update asset"):
            asset_id = st.text_input("Asset ID", key="asset_id")
            hostname = st.text_input("Hostname", key="asset_hostname")
            ip_address = st.text_input("IP address", key="asset_ip")
            operating_system = st.text_input("Operating system", key="asset_os")
            owner = st.text_input("Owner", key="asset_owner")
            criticality = st.slider("Criticality", 0, 10, 0, key="asset_criticality")
            if st.button("Save asset", key="save_asset") and asset_id.strip():
                actor = require_permission("incident.write")
                if actor:
                    AssetManager(repository).upsert(asset_id.strip(), hostname=hostname or None, ip_address=ip_address or None, operating_system=operating_system or None, owner=owner or None, criticality=criticality, status="active")
                    st.success(f"Asset {asset_id.strip()} saved.", title="Asset inventory updated")
        return

    if view == "SOC Analytics":
        report_period = st.selectbox("Report period", ["Current selection", "Daily", "Weekly", "Monthly"], key="analytics_period")
        period_minutes = {"Daily": 1440, "Weekly": 10080, "Monthly": 43200}.get(report_period)
        report_start, report_end = _time_bounds(f"Last {'24 hours' if report_period == 'Daily' else '7 days' if report_period == 'Weekly' else '30 days'}" if period_minutes else "All available")
        metrics = repository.metrics_snapshot(start_time=report_start, end_time=report_end)
        with st.container(horizontal=True):
            st.metric("Total events", metrics["total_events"], border=True)
            st.metric("Total alerts", metrics["total_alerts"], border=True)
            st.metric("Critical alerts", metrics["critical_alerts"], border=True)
            st.metric("Open incidents", metrics["open_incidents"], border=True)
        st.write("**Mean time to detect (seconds):**", metrics["mean_time_to_detect_seconds"] if metrics["mean_time_to_detect_seconds"] is not None else "N/A")
        st.write("**Mean time to resolve (seconds):**", metrics["mean_time_to_resolve_seconds"] if metrics["mean_time_to_resolve_seconds"] is not None else "N/A")
        st.write("**False-positive rate:**", metrics["false_positive_rate"] if metrics["false_positive_rate"] is not None else "N/A")
        st.write("**Incident resolution rate:**", metrics["incident_resolution_rate"] if metrics["incident_resolution_rate"] is not None else "N/A")
        st.write("**Escalation rate:**", metrics["escalation_rate"] if metrics["escalation_rate"] is not None else "N/A")
        st.write("**Detection effectiveness (alerts/events):**", metrics["detection_effectiveness"] if metrics["detection_effectiveness"] is not None else "N/A")
        if metrics["alerts_by_rule"]:
            st.bar_chart(metrics["alerts_by_rule"], x_label="Rule", y_label="Alerts", height=300)
        else:
            st.info("No alert volume is available for this report period.")
        if metrics["events_by_source"]:
            st.bar_chart(metrics["events_by_source"], x_label="Source", y_label="Events", height=300)
        else:
            st.info("No event volume is available for this report period.")
        st.dataframe([{"Analyst": analyst, "Assigned alerts": count} for analyst, count in metrics["analyst_workload"].items()], width="stretch", hide_index=True)
        st.download_button("Export metrics JSON", records_json([metrics]), file_name="soc-metrics.json", mime="application/json", key="metrics_json")
        st.download_button("Export metrics CSV", records_csv([metrics]), file_name="soc-metrics.csv", mime="text/csv", key="metrics_csv")
        st.download_button("Export metrics PDF", metrics_pdf(metrics, title=f"SOC Analytics Report - {report_period}"), file_name="soc-metrics.pdf", mime="application/pdf", key="metrics_pdf")
        return

    if view == "Integration Management":
        summaries = repository.event_source_summary(start_time=start_time, end_time=end_time)
        health = repository.list_ingestion_health()
        source_rows = health or [dict(row, status="observed" if row["received"] else "disconnected", errors=0, last_error=None, last_success=row["last_seen"]) for row in summaries]
        st.dataframe(source_rows, width="stretch", hide_index=True, alt="Observed integration sources")
        if not source_rows:
            st.info("No connector has reported an ingestion result yet.", title="No integration telemetry")
        st.info("A source is labeled observed only when persisted events exist. Unconfigured external connectors are never reported as healthy.", title="Integration status policy")
        return

    if view == "System Health":
        health = repository.health_check()
        health_counts = health.get("counts", {})
        with st.container(horizontal=True):
            st.metric("Rules loaded", len(rules), border=True)
            st.metric("Events persisted", health_counts.get("security_events", "N/A"), border=True)
            st.metric("Alerts persisted", health_counts.get("alerts", "N/A"), border=True)
            st.metric("Audit records", health_counts.get("audit_log", "N/A"), border=True)
        if health["integrity"] == "ok":
            st.success(f"{health.get('backend', 'sqlite').title()} integrity check passed and the replay pipeline is operational.", title="System health")
        else:
            st.error(f"{health.get('backend', 'database').title()} integrity check returned: {health['integrity']}", title="System health issue")
        st.json(health)
        return

    if view == "Administration":
        st.write("Administrative controls remain local and explicit in offline lab mode.")
        st.json({"rules_directory": str(RULES_DIR), "database": "configured SQLAlchemy URL" if SETTINGS.database_url else str(DATABASE_PATH), "database_backend": "sqlalchemy" if SETTINGS.database_url else "sqlite", "event_mode": "sample or upload", "offline_mode": SETTINGS.offline_mode, "external_intel_enabled": SETTINGS.allow_external_intel, "automatic_containment": False})
        if SETTINGS.offline_mode:
            st.info("Offline mode uses the explicit local SOC Analyst L1 session; no credentials leave this process.", title="Offline authentication policy")
        else:
            auth = AuthenticationService(repository)
            logged_in = st.session_state.get("auth_user")
            if logged_in:
                st.success(f"Signed in as {logged_in.username} ({logged_in.role}).", title="Authenticated")
                if st.button("Sign out", key="sign_out"):
                    st.session_state.pop("auth_user", None)
                    st.rerun()
            else:
                with st.form("login_form"):
                    login_username = st.text_input("Username")
                    login_password = st.text_input("Password", type="password")
                    submit_login = st.form_submit_button("Sign in")
                if submit_login:
                    result = auth.login(login_username, login_password)
                    if result.user:
                        st.session_state["auth_user"] = result.user
                        st.rerun()
                    st.error(result.reason or "Login failed", title="Authentication failed")
            if repository.user_count() == 0:
                with st.form("bootstrap_user_form"):
                    bootstrap_username = st.text_input("Initial administrator username")
                    bootstrap_password = st.text_input("Initial administrator password", type="password")
                    bootstrap_submit = st.form_submit_button("Create initial administrator")
                if bootstrap_submit:
                    try:
                        auth.create_user(bootstrap_username, bootstrap_password, "SOC Admin")
                        st.success("Initial administrator created; sign in above.", title="Account created")
                    except ValueError as exc:
                        st.error(str(exc), title="Could not create account")
        st.subheader("Recent audit trail")
        st.dataframe(repository.list_audit_log(limit=page_size), width="stretch", hide_index=True)


def main() -> None:
    st.set_page_config(page_title="SOC correlation engine", page_icon=":material/security:", layout="wide")
    st.title("SOC correlation engine")
    st.caption("Replay security telemetry against transparent, JSON-defined detection rules.")

    repository = get_repository()
    rules = load_effective_rules(repository)
    rule_ids = sorted(rule["id"] for rule in rules)
    severities = sorted({rule["severity"] for rule in rules})
    with st.sidebar:
        if st.session_state.get("selected_view") not in VIEWS:
            st.session_state["selected_view"] = VIEWS[0]
        view = st.pills(
            "Page", VIEWS, selection_mode="single", key="selected_view", wrap=True,
            help="Choose a SOC workspace. The selected pill is highlighted in the active theme.",
        )
        st.divider()
        st.header("Replay and triage")
        user = current_user()
        if user:
            st.caption(f"Analyst: {user.username} · {user.role}")
        elif not SETTINGS.offline_mode:
            st.caption("Unauthenticated read-only session")
        uploaded_file = st.file_uploader("Upload events", type=["jsonl", "json"], help="Upload newline-delimited JSON events using the project event schema.")
        use_sample = st.toggle("Use included sample events", value=uploaded_file is None)
        severity_filter = st.multiselect("Severity", severities, default=[])
        rule_filter = st.multiselect("Detection rule", rule_ids, default=[])
        status_filter = st.multiselect("Investigation status", STATUSES, default=[])
        search = st.text_input("Global search", placeholder="IP, host, username, event, alert, or rule")
        source_filter = st.text_input("Event source", placeholder="sysmon, wazuh, suricata")
        event_category_filter = st.text_input("Event category", placeholder="endpoint, network")
        hostname_filter = st.text_input("Hostname")
        source_ip_filter = st.text_input("Source IP")
        username_filter = st.text_input("Username")
        analyst_filter = st.text_input("Assigned analyst")
        mitre_filter = st.text_input("MITRE technique", placeholder="T1110")
        risk_min_filter = st.number_input("Minimum risk score", min_value=0, max_value=100, value=0, step=5)
        time_range = st.selectbox("Time range", TIME_RANGES, index=0)
        custom_start = custom_end = None
        if time_range == "Custom":
            custom_start = st.date_input("Start date")
            custom_end = st.date_input("End date")
        page_size = st.select_slider("Rows per page", options=[25, 50, 100, 250], value=50)
        with st.expander("Saved searches and notifications"):
            saved_name = st.text_input("Save current filters as", key="saved_search_name")
            if st.button("Save search", key="save_search") and saved_name.strip():
                actor = require_permission("read")
                if actor:
                    repository.save_search(saved_name, {"severity": severity_filter, "rule_id": rule_filter, "status": status_filter, "search": search, "source": source_filter, "event_category": event_category_filter, "hostname": hostname_filter, "source_ip": source_ip_filter, "username": username_filter, "analyst": analyst_filter, "mitre_technique": mitre_filter, "min_risk": int(risk_min_filter), "time_range": time_range}, owner=actor.username)
                    st.success("Search saved.", title="Saved search")
            unread = repository.list_notifications(recipient="offline-analyst", unread_only=True, limit=10)
            st.caption(f"Unread notifications: {len(unread)}")
            for notification in unread:
                st.write(f"{notification['created_at']} · {notification['message']}")
                if st.button("Mark read", key=f"read_notification_{notification['notification_id']}"):
                    repository.mark_notification_read(notification["notification_id"])
                    st.rerun()
        st.divider()
        st.caption(f"{len(rules)} rules loaded from `{RULES_DIR.name}/`")

    start_time, end_time = _time_bounds(time_range, custom_start, custom_end)
    filters = {
        "severity": severity_filter or None, "rule_id": rule_filter or None, "status": status_filter or None,
        "search": search or None, "source": source_filter or None, "event_category": event_category_filter or None,
        "hostname": hostname_filter or None, "source_ip": source_ip_filter or None, "username": username_filter or None,
        "analyst": analyst_filter or None, "mitre_technique": mitre_filter or None, "min_risk": int(risk_min_filter) if risk_min_filter else None,
        "start_time": start_time, "end_time": end_time, "page_size": int(page_size),
    }

    if view == "Sample example":
        render_sample_example(rules)
        return

    try:
        if uploaded_file is not None and not use_sample:
            events = parse_uploaded_events(uploaded_file.getvalue(), uploaded_file.name)
            source_label = uploaded_file.name
        else:
            events = load_sample_events()
            source_label = SAMPLE_EVENTS.name
        normalized_events = [normalize_event(event, source=event.get("event_source")) for event in events]
        persisted_assets = repository.list_assets(limit=1000)
        asset_context = {
            key: int(asset.get("criticality") or 0)
            for asset in persisted_assets
            for key in (asset.get("asset_id"), asset.get("hostname"), asset.get("ip_address"))
            if key
        }
        engine = CorrelationEngine(rules, asset_criticality=asset_context)
        alerts = repository.filter_suppressed_alerts(engine.run(events))
        st.session_state["rule_performance"] = engine.performance_stats
        repository.save_events([event.to_dict() for event in normalized_events])
        repository.save_alerts(alerts)
        asset_manager = AssetManager(repository)
        for event in normalized_events:
            if event.hostname or event.source_ip:
                asset_manager.upsert(
                    event.hostname or event.source_ip or event.event_id,
                    hostname=event.hostname, ip_address=event.source_ip,
                    status="observed", last_seen=event.timestamp,
                )
        initialise_state(alerts)
        alerts = apply_triage_state(alerts)
    except (UnicodeDecodeError, ValueError) as exc:
        st.error(str(exc), title="Could not load events")
        st.stop()

    if severity_filter:
        alerts = [a for a in alerts if a["severity"] in severity_filter]
    if rule_filter:
        alerts = [a for a in alerts if a["rule_id"] in rule_filter]
    if status_filter:
        alerts = [a for a in alerts if a["status"] in status_filter]
    if search:
        query = search.casefold()
        alerts = [a for a in alerts if query in json.dumps(a, default=str).casefold()]

    if view != "SOC Command Center":
        render_operational_page(view, events, alerts, rules, repository, filters)
        return

    dashboard_alert_filters = {"severity": filters["severity"], "status": filters["status"], "rule_id": filters["rule_id"], "source_ip": filters["source_ip"], "analyst": filters["analyst"], "mitre_technique": filters["mitre_technique"], "min_risk": filters["min_risk"], "start_time": start_time, "end_time": end_time}
    dashboard_event_filters = {"source": filters["source"], "event_category": filters["event_category"], "hostname": filters["hostname"], "source_ip": filters["source_ip"], "username": filters["username"], "start_time": start_time, "end_time": end_time}
    total_events = repository.count_events(**dashboard_event_filters)
    total_alerts = repository.count_alerts(**dashboard_alert_filters)
    critical_alerts = repository.count_alerts(**{**dashboard_alert_filters, "severity": "critical"})
    high_risk_alerts = repository.count_alerts(**{**dashboard_alert_filters, "min_risk": max(60, filters["min_risk"] or 0)})
    open_incidents = repository.count_incidents(status=["new", "open", "investigating", "escalated"])
    resolved_incidents = repository.count_incidents(status=["resolved", "closed"])
    active_sources = len(repository.event_source_summary(start_time=start_time, end_time=end_time))
    summary = repository.alert_summary(start_time=start_time, end_time=end_time)
    command_metrics = repository.metrics_snapshot(start_time=start_time, end_time=end_time)
    severity_counts = summary["by_severity"]
    status_counts = summary["by_status"]
    with st.container(horizontal=True):
        st.metric("Total events", total_events, border=True)
        st.metric("Events per minute", command_metrics.get("events_per_minute") if command_metrics.get("events_per_minute") is not None else "N/A", border=True)
        st.metric("Total alerts", total_alerts, border=True)
        st.metric("Critical alerts", critical_alerts, border=True)
        st.metric("High-risk alerts", high_risk_alerts, border=True)
        st.metric("Open incidents", open_incidents, border=True)
        st.metric("Resolved incidents", resolved_incidents, border=True)
        st.metric("Active sources", active_sources, border=True)

    overview, queue, scenarios, reference, example = st.tabs(["Overview", "Alert queue", "Scenario lab", "Rules and schema", "Sample example"])
    with overview:
        left, right = st.columns(2)
        with left.container(border=True):
            st.subheader("Severity distribution")
            if severity_counts:
                st.bar_chart({"Alerts": dict(severity_counts)}, x_label="Severity", y_label="Alerts", height=260)
            else:
                st.info("No alert severity data in the selected range.")
        with right.container(border=True):
            st.subheader("Investigation status")
            if status_counts:
                st.bar_chart({"Alerts": dict(status_counts)}, x_label="Status", y_label="Alerts", height=260)
            else:
                st.info("No investigation status data in the selected range.")
        chart_left, chart_right = st.columns(2)
        with chart_left:
            st.subheader("Security events over time")
            if command_metrics["event_volume_by_day"]:
                st.line_chart({"Events": command_metrics["event_volume_by_day"]}, x_label="Date", y_label="Events", height=260)
            else:
                st.info("No event volume in the selected range.")
        with chart_right:
            st.subheader("Alerts by detection rule")
            if command_metrics["alerts_by_rule"]:
                st.bar_chart(command_metrics["alerts_by_rule"], x_label="Rule", y_label="Alerts", height=260)
            else:
                st.info("No alert volume in the selected range.")
        chart_left, chart_right = st.columns(2)
        with chart_left:
            st.subheader("Events by source")
            if command_metrics["events_by_source"]:
                st.bar_chart(command_metrics["events_by_source"], x_label="Source", y_label="Events", height=260)
            else:
                st.info("No event sources in the selected range.")
            st.subheader("Top source IP addresses")
            st.dataframe([{"Source IP": key, "Events": value} for key, value in command_metrics["top_source_ips"].items()], width="stretch", hide_index=True)
        with chart_right:
            st.subheader("Most targeted assets")
            st.dataframe([{"Asset": key, "Events": value} for key, value in command_metrics["top_assets"].items()], width="stretch", hide_index=True)
            st.subheader("Incident status distribution")
            if command_metrics["incidents_by_status"]:
                st.bar_chart(command_metrics["incidents_by_status"], x_label="Status", y_label="Incidents", height=220)
            else:
                st.info("No incident status data in the selected range.")
        mitre_rows = [_alert_display(row) for row in repository.query_alerts(start_time=start_time, end_time=end_time, limit=1000)]
        mitre_counts: Counter[str] = Counter()
        for row in mitre_rows:
            for technique in row.get("mitre", []):
                if isinstance(technique, dict):
                    mitre_counts[technique.get("id", "unknown")] += 1
        st.subheader("MITRE ATT&CK technique distribution")
        if mitre_counts:
            st.bar_chart(dict(mitre_counts), x_label="Technique", y_label="Alerts", height=260)
        else:
            st.info("No MITRE technique observations in the selected range.")
        tactic_distribution = tactic_counts(mitre_rows)
        st.subheader("MITRE ATT&CK tactic distribution")
        if tactic_distribution:
            st.bar_chart(tactic_distribution, x_label="Tactic", y_label="Mapped alert techniques", height=240)
        else:
            st.info("No MITRE tactic observations in the selected range.")
        widget_left, widget_right = st.columns(2)
        with widget_left:
            st.subheader("Latest security events")
            latest_events = repository.query_events(start_time=start_time, end_time=end_time, limit=5)
            st.dataframe([
                {"Timestamp": row["timestamp"], "Event ID": row["event_id"], "Source": row["source"],
                 "Type": row["event_type"], "Hostname": row.get("hostname"), "Source IP": row.get("source_ip")}
                for row in latest_events
            ], width="stretch", hide_index=True, alt="Latest persisted security events")
            st.subheader("Top detection rules")
            st.dataframe([
                {"Rule": rule_id, "Alerts": count}
                for rule_id, count in list(sorted(command_metrics["alerts_by_rule"].items(), key=lambda item: item[1], reverse=True))[:5]
            ], width="stretch", hide_index=True, alt="Top detection rules by alert count")
        with widget_right:
            st.subheader("Integration health")
            integration_rows = repository.list_ingestion_health()
            if integration_rows:
                st.dataframe(integration_rows[:5], width="stretch", hide_index=True, alt="Persisted integration health")
            else:
                st.info("No connector health records have been reported.")
            st.subheader("Recent analyst activities")
            st.dataframe(repository.list_audit_log(limit=5), width="stretch", hide_index=True, alt="Recent persisted analyst activities")
        st.subheader("Recent critical alerts")
        critical_rows = repository.query_alerts(severity="critical", start_time=start_time, end_time=end_time, limit=5)
        st.dataframe([{"Alert": row["alert_id"], "Rule": row["rule_id"], "Status": row["status"], "Risk": row.get("risk_score") or "N/A"} for row in critical_rows], width="stretch", hide_index=True)
        st.subheader("Unassigned alerts")
        # SQLite stores unassigned analysts as NULL; expose them honestly when present.
        unassigned = [row for row in repository.query_alerts(start_time=start_time, end_time=end_time, limit=1000) if not row.get("analyst")][:5]
        st.dataframe([{"Alert": row["alert_id"], "Rule": row["rule_id"], "Severity": row["severity"]} for row in unassigned], width="stretch", hide_index=True)

    with queue:
        queue_alerts = repository.query_alerts(**dashboard_alert_filters, limit=filters["page_size"])
        if not queue_alerts:
            st.success("No alerts matched the selected filters.", title="Clean replay")
        else:
            st.dataframe([{"Alert": row["alert_id"], "Rule": row["rule_id"], "Severity": row["severity"], "Risk": row.get("risk_score") or "N/A", "Status": row["status"], "Analyst": row.get("analyst") or "Unassigned", "Evidence": len(_json_column(row.get("evidence"), []))} for row in queue_alerts], width="stretch", hide_index=True, column_config={"Severity": st.column_config.TextColumn(width="small"), "Status": st.column_config.TextColumn(width="small"), "Evidence": st.column_config.NumberColumn(width="small")})
            st.subheader("Alert details")
            for alert in [_alert_display(row) for row in queue_alerts]:
                with st.expander(f"{alert['rule_id']} · {alert['rule_name']} · {alert['severity']}"):
                    left, right = st.columns(2)
                    left.write(f"**First seen:** {alert['first_seen']}")
                    left.write(f"**Last seen:** {alert['last_seen']}")
                    right.write(f"**Confidence:** {alert.get('confidence') or 'N/A'}")
                    right.write(f"**Risk:** {alert.get('risk_score') or 'N/A'}")
                    right.write(f"**Analyst:** {alert.get('analyst') or 'Unassigned'}")
                    st.write("**Evidence**")
                    st.dataframe(alert["evidence"], width="stretch", hide_index=True)
                    st.write("**MITRE mapping**")
                    st.json(alert.get("mitre", []))

    with scenarios:
        st.subheader("Detection scenario lab")
        st.caption("Run deterministic positive, negative, boundary, and validation cases against every loaded rule.")
        scenario_results = run_scenario_suite(rules)
        passed = sum(result["passed"] for result in scenario_results)
        failed = len(scenario_results) - passed
        with st.container(horizontal=True):
            st.metric("Scenarios", len(scenario_results), border=True)
            st.metric("Passed", passed, border=True)
            st.metric("Failed", failed, border=True)
            st.metric("Rules covered", len(rules), border=True)
        if st.button("Persist scenario run", key="persist_scenario_run"):
            actor = require_permission("read")
            if actor:
                saved = repository.save_scenario_results(scenario_results, actor=actor.username)
                st.success(f"Persisted {saved} scenario results for coverage reporting.", title="Scenario run saved")
        show_passed = st.toggle("Show passing scenarios", value=False, key="show_passing_scenarios")
        visible_results = scenario_results if show_passed else [result for result in scenario_results if not result["passed"]]
        if failed == 0:
            st.success("All scenario checks passed.", title="Scenario suite healthy")
        elif not visible_results:
            st.success("No failing scenarios are currently visible.", title="Scenario suite healthy")
        else:
            st.error(f"{failed} scenario(s) failed. Expand a case for details.", title="Scenario suite needs attention")
        summary = [
            {"Scenario": result["name"], "Category": result["category"], "Expected": result["expected"], "Actual": result["actual"], "Result": "PASS" if result["passed"] else "FAIL", "Events": len(result["events"])}
            for result in visible_results
        ]
        if summary:
            st.dataframe(summary, width="stretch", hide_index=True)
            for result in visible_results:
                state = "Passed" if result["passed"] else "Failed"
                with st.expander(f"{state}: {result['name']}"):
                    st.write(f"**Expected:** `{result['expected']}` · **Actual:** `{result['actual']}`")
                    if result.get("error"):
                        st.error(result["error"], title="Scenario error")
                    if result.get("alerts"):
                        st.json(result["alerts"])
                    st.dataframe(result["events"], width="stretch", hide_index=True)

    with reference:
        st.subheader("Detection catalog")
        st.dataframe([{"Rule": r["id"], "Name": r["name"], "Severity": r["severity"], "Window (s)": r["window_seconds"]} for r in rules], width="stretch", hide_index=True)
        st.info("Events must contain an ISO-8601 timestamp. Source-specific fields are preserved as evidence.", title="Event contract")

    with example:
        render_sample_example(rules)

    export = json.dumps(alerts, indent=2, default=str)
    st.download_button("Download alerts as JSON", data=export, file_name="soc-alerts.json", mime="application/json", icon=":material/download:", width="content")
    st.caption(f"Source: {source_label} · Status and notes are stored for this dashboard session.")


if __name__ == "__main__":
    main()
