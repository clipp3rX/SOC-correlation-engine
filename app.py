"""Streamlit SOC triage dashboard for the correlation engine."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

import streamlit as st

from correlation_engine.engine import CorrelationEngine
from correlation_engine.loader import load_events, load_rules
from correlation_engine.scenarios import run_scenario_suite

ROOT = Path(__file__).parent
RULES_DIR = ROOT / "rules"
SAMPLE_EVENTS = ROOT / "samples" / "events.jsonl"
STATUSES = ["new", "investigating", "resolved", "false positive"]
VIEWS = ["SOC dashboard", "Sample example"]


@st.cache_data
def load_rule_catalog() -> list[dict[str, Any]]:
    return load_rules(RULES_DIR)


@st.cache_data
def load_sample_events() -> list[dict[str, Any]]:
    return load_events(SAMPLE_EVENTS)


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
        {"Rule": a["rule_id"], "Detection": a["rule_name"], "Severity": a["severity"],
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


def main() -> None:
    st.set_page_config(page_title="SOC correlation engine", page_icon=":material/security:", layout="wide")
    st.title("SOC correlation engine")
    st.caption("Replay security telemetry against transparent, JSON-defined detection rules.")

    rules = load_rule_catalog()
    rule_ids = sorted(rule["id"] for rule in rules)
    severities = sorted({rule["severity"] for rule in rules})
    with st.sidebar:
        view = st.radio("Page", VIEWS, key="selected_view")
        st.divider()
        st.header("Replay and triage")
        uploaded_file = st.file_uploader("Upload events", type=["jsonl", "json"], help="Upload newline-delimited JSON events using the project event schema.")
        use_sample = st.toggle("Use included sample events", value=uploaded_file is None)
        severity_filter = st.multiselect("Severity", severities, default=[])
        rule_filter = st.multiselect("Detection rule", rule_ids, default=[])
        status_filter = st.multiselect("Investigation status", STATUSES, default=[])
        search = st.text_input("Search alerts", placeholder="IP, host, username, or rule name")
        st.divider()
        st.caption(f"{len(rules)} rules loaded from `{RULES_DIR.name}/`")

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
        alerts = CorrelationEngine(rules).run(events)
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

    severity_counts = Counter(a["severity"] for a in alerts)
    status_counts = Counter(a["status"] for a in alerts)
    with st.container(horizontal=True):
        st.metric("Events processed", len(events), border=True)
        st.metric("Alerts in view", len(alerts), border=True)
        st.metric("High / critical", severity_counts.get("high", 0) + severity_counts.get("critical", 0), border=True)
        st.metric("Needs investigation", status_counts.get("new", 0) + status_counts.get("investigating", 0), border=True)

    overview, queue, scenarios, reference, example = st.tabs(["Overview", "Alert queue", "Scenario lab", "Rules and schema", "Sample example"])
    with overview:
        left, right = st.columns(2)
        with left.container(border=True):
            st.subheader("Severity distribution")
            st.bar_chart({"Alerts": dict(severity_counts)}, x_label="Severity", y_label="Alerts", height=260)
        with right.container(border=True):
            st.subheader("Investigation status")
            st.bar_chart({"Alerts": dict(status_counts)}, x_label="Status", y_label="Alerts", height=260)
        trend = Counter(a["first_seen"][:10] for a in alerts)
        st.subheader("Alert trend")
        st.line_chart({"Alerts": dict(sorted(trend.items()))}, x_label="Date", y_label="Alerts", height=280)

    with queue:
        if not alerts:
            st.success("No alerts matched the selected filters.", title="Clean replay")
        else:
            st.dataframe(alert_rows(alerts), width="stretch", hide_index=True, column_config={"Severity": st.column_config.TextColumn(width="small"), "Status": st.column_config.TextColumn(width="small"), "Evidence": st.column_config.NumberColumn(width="small")})
            st.subheader("Alert details")
            for alert in alerts:
                with st.expander(f"{alert['rule_id']} · {alert['rule_name']} · {alert['severity']}"):
                    left, right = st.columns(2)
                    left.write(f"**First seen:** {alert['first_seen']}")
                    left.write(f"**Last seen:** {alert['last_seen']}")
                    right.write(f"**Confidence:** {alert['confidence']}")
                    right.write(f"**Group:** {', '.join(str(value) for value in alert['group'])}")
                    status_key = f"status_{alert['alert_id']}"
                    note_key = f"note_{alert['alert_id']}"
                    st.selectbox("Investigation status", STATUSES, key=status_key, index=STATUSES.index(alert["status"]))
                    st.text_area("Analyst notes", key=note_key, height=80)
                    st.session_state["alert_status"][alert["alert_id"]] = st.session_state[status_key]
                    st.session_state["alert_notes"][alert["alert_id"]] = st.session_state[note_key]
                    st.write("**Evidence**")
                    st.dataframe(alert["evidence"], width="stretch", hide_index=True)
                    if alert["investigation"]:
                        st.write("**Investigation guidance**")
                        for item in alert["investigation"]:
                            st.write(f"- {item}")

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
