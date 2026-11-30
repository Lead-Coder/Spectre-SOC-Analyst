import json
import pandas as pd
import streamlit as st
from src.services.api_client import api, ApiError
from src.ui.components import section_title, require_ingestion_id
from src.visualizations import events_over_time, type_distribution, auth_outcomes


def render_explorer() -> None:
    st.markdown("<div class='eyebrow'>TELEMETRY / NORMALIZED EVENT EXPLORER</div>", unsafe_allow_html=True)
    ingestion_id = require_ingestion_id("explorer_id")
    if not ingestion_id: st.info("Enter an ingestion ID to explore its normalized events."); return
    try:
        with st.spinner("Loading normalized event stream…"):
            events = api.events(ingestion_id).get("events", [])
    except ApiError as exc: st.error(str(exc)); return
    if not events: st.warning("This ingestion contains no normalized events."); return
    frame = pd.DataFrame(events)
    section_title("EVENT TELEMETRY")
    left, right = st.columns(2)
    with left: st.plotly_chart(events_over_time(events), use_container_width=True)
    with right: st.plotly_chart(type_distribution(events), use_container_width=True)
    left, right = st.columns([1, 1])
    with left: section_title("AUTH OUTCOMES"); st.plotly_chart(auth_outcomes(events), use_container_width=True)
    with right:
        section_title("TOP SOURCE IPS")
        ips = frame.get("source_ip", pd.Series(dtype=str)).fillna("unknown").value_counts().head(8).reset_index()
        ips.columns = ["SOURCE IP", "EVENTS"]
        st.dataframe(ips, use_container_width=True, hide_index=True)
    section_title("FILTER EVENT STREAM")
    f1, f2, f3 = st.columns(3)
    with f1: types = st.multiselect("EVENT TYPE", sorted(frame["event_type"].dropna().astype(str).unique()))
    with f2: severities = st.multiselect("SEVERITY", sorted(frame["severity"].dropna().astype(str).unique()))
    with f3: anomaly = st.selectbox("ANOMALY STATUS", ["All", "Anomalous only", "Normal only"])
    f4, f5, f6 = st.columns(3)
    with f4: users = st.multiselect("USERNAME", sorted(frame["username"].dropna().astype(str).unique()))
    with f5: ips = st.multiselect("SOURCE IP", sorted(frame["source_ip"].dropna().astype(str).unique()))
    with f6: search = st.text_input("SEARCH MESSAGE", placeholder="keyword, IP, resource…")
    filtered = frame.copy()
    if types: filtered = filtered[filtered["event_type"].astype(str).isin(types)]
    if severities: filtered = filtered[filtered["severity"].astype(str).isin(severities)]
    if users: filtered = filtered[filtered["username"].astype(str).isin(users)]
    if ips: filtered = filtered[filtered["source_ip"].astype(str).isin(ips)]
    if anomaly == "Anomalous only": filtered = filtered[filtered["is_anomaly"] == True]
    if anomaly == "Normal only": filtered = filtered[filtered["is_anomaly"] != True]
    if search:
        searchable = filtered.astype(str).apply(lambda row: row.str.contains(search, case=False, na=False, regex=False).any(), axis=1)
        filtered = filtered[searchable]
    st.caption(f"{len(filtered)} OF {len(frame)} EVENTS MATCH THE CURRENT FILTER SET")
    table_columns = [c for c in ["timestamp", "event_id", "event_type", "action", "hostname", "severity", "username", "source_ip", "destination_ip", "status", "anomaly_score", "is_anomaly", "message"] if c in filtered]
    ordered = filtered[table_columns].sort_values("timestamp", ascending=False, na_position="last")
    pages = max(1, (len(ordered) + 99) // 100)
    page = st.number_input("Page", min_value=1, max_value=pages, step=1)
    st.dataframe(ordered.iloc[(page - 1) * 100:page * 100], use_container_width=True, hide_index=True)
    section_title("EVENT INSPECTOR")
    if filtered.empty: st.caption("No event is available for detailed inspection."); return
    option_map = {f"{idx} // {row.get('event_type', 'unknown')} // {str(row.get('timestamp', ''))[:19]}": idx for idx, row in filtered.iterrows()}
    selected = st.selectbox("SELECT EVENT", list(option_map))
    event = filtered.loc[option_map[selected]].to_dict()
    d1, d2 = st.columns(2)
    with d1:
        st.markdown("**MESSAGE**"); st.code(str(event.get("message", "—")), language=None)
        st.markdown("**ANOMALY REASONS**"); st.write(event.get("anomaly_reasons") or ["No anomaly reasons reported."])
    with d2:
        st.markdown("**NETWORK & RESOURCE**")
        st.json({k: event.get(k) for k in ["timestamp", "source_ip", "destination_ip", "source_port", "destination_port", "hostname", "resource", "anomaly_score", "is_anomaly"]})
        with st.expander("RAW EVENT DATA"):
            st.code(json.dumps(event.get("raw_data") or {}, indent=2, default=str), language="json")
