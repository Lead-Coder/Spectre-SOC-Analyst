import streamlit as st
from src.services.api_client import api, ApiError
from src.ui.components import section_title, hud_kpi, severity_badge, event_rows
from src.visualizations import severity_distribution, type_distribution


def render_dashboard() -> None:
    st.markdown("<div class='eyebrow'>OVERVIEW / TELEMETRY STATUS</div>", unsafe_allow_html=True)
    try:
        history = api.ingestions()
    except ApiError as error:
        st.error(str(error))
        return
    options = {item["id"]: item for item in history}
    active = st.session_state.ingestion_id
    if options:
        selected = st.selectbox("Ingestion", list(options), index=list(options).index(active) if active in options else 0,
                                format_func=lambda key: f'{options[key].get("original_filename") or "Pasted logs"} | {key[:8]}')
        st.session_state.ingestion_id = selected
    ingestion_id = st.session_state.ingestion_id
    if not ingestion_id:
        st.info("Awaiting telemetry. Ingest a log source to populate the operational dashboard.")
        c1, c2 = st.columns([1, 3])
        with c1:
            st.button("OPEN LOG INGESTION", on_click=lambda: st.session_state.update(page_nav="Log Ingestion"))
        return
    try:
        with st.spinner("Synchronizing incident telemetry…"):
            summary, events_response, incidents_response = api.summary(ingestion_id), api.events(ingestion_id), api.incidents(ingestion_id)
    except ApiError as exc:
        st.error(str(exc)); return
    events, incidents = events_response.get("events", []), incidents_response.get("incidents", [])
    kpis = st.columns(4)
    with kpis[0]: hud_kpi("TOTAL EVENTS", summary.get("total_events", 0))
    with kpis[1]: hud_kpi("ANOMALOUS SIGNALS", summary.get("anomalous_events", 0))
    with kpis[2]: hud_kpi("INCIDENT CANDIDATES", summary.get("incident_count", 0))
    with kpis[3]: hud_kpi("MAX SEVERITY", str(summary.get("highest_severity", "unknown")).upper(), str(summary.get("highest_severity", "")))
    left, right = st.columns(2)
    with left: section_title("INCIDENT SEVERITY DISTRIBUTION"); st.plotly_chart(severity_distribution(incidents), use_container_width=True)
    with right: section_title("EVENT TYPE DISTRIBUTION"); st.plotly_chart(type_distribution(events), use_container_width=True)
    section_title("RECENT INCIDENT CANDIDATES")
    if incidents:
        rows = [{"Incident": i.get("incident_id", "—")[:12], "Type": i.get("incident_type") or "Unclassified", "Severity": i.get("severity", "unknown").upper(), "Correlated Events": i.get("event_count", 0), "Status": i.get("status", "candidate")} for i in incidents]
        st.dataframe(rows, use_container_width=True, hide_index=True)
    else: st.warning("No incident candidates returned for this ingestion.")
    section_title("RECENT SUSPICIOUS ACTIVITY")
    suspicious = [e for e in events if e.get("is_anomaly")][-10:][::-1]
    if suspicious: st.dataframe(event_rows(suspicious), use_container_width=True, hide_index=True)
    else: st.caption("No anomalous events detected in this ingestion.")
    quick_a, quick_b = st.columns(2)
    quick_a.button("INVESTIGATE INCIDENTS", on_click=lambda: st.session_state.update(page_nav="Investigation"))
    quick_b.button("EXPLORE EVENT STREAM", on_click=lambda: st.session_state.update(page_nav="Event Explorer"))
