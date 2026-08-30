import streamlit as st
from src.services.api_client import api, ApiError
from src.ui.components import section_title, severity_badge, require_ingestion_id, event_rows
from src.visualizations import attack_timeline


def render_investigation() -> None:
    st.markdown("<div class='eyebrow'>CASEWORK / CORRELATED INCIDENTS</div>", unsafe_allow_html=True)
    ingestion_id = require_ingestion_id("investigation_id")
    if not ingestion_id: st.info("Enter an ingestion ID, or process a log source first."); return
    try:
        with st.spinner("Retrieving correlated incident candidates…"):
            data = api.incidents(ingestion_id)
    except ApiError as exc: st.error(str(exc)); return
    incidents = data.get("incidents", [])
    section_title(f"{len(incidents)} INCIDENT CANDIDATE(S) DETECTED")
    if not incidents: st.warning("No incident candidates were found for this ingestion."); return
    for index, incident in enumerate(incidents, 1):
        label = f"{index:02d} // {incident.get('incident_type') or 'UNCLASSIFIED'} // {incident.get('severity', 'unknown').upper()}"
        with st.expander(label, expanded=index == 1):
            a, b, c, d = st.columns(4)
            a.metric("SEVERITY", incident.get("severity", "unknown").upper())
            b.metric("CORRELATED EVENTS", incident.get("event_count", 0))
            c.metric("ANOMALIES", incident.get("suspicious_event_count", 0))
            d.metric("STATUS", incident.get("status", "candidate").upper())
            st.markdown(severity_badge(incident.get("severity")), unsafe_allow_html=True)
            st.write(incident.get("summary") or "No incident narrative was returned by the backend.")
            cols = st.columns(3)
            cols[0].markdown("**SOURCE IPS**\n\n" + (", ".join(incident.get("source_ips", [])) or "—"))
            cols[1].markdown("**USERS**\n\n" + (", ".join(incident.get("usernames", [])) or "—"))
            cols[2].markdown("**HOSTS**\n\n" + (", ".join(incident.get("hostnames", [])) or "—"))
            evidence = incident.get("evidence", [])
            if evidence: st.markdown("**EVIDENCE COLLECTED**\n\n" + "\n".join(f"- {item}" for item in evidence))
            section_title("ATTACK SEQUENCE")
            events = incident.get("events", [])
            st.plotly_chart(attack_timeline(events), use_container_width=True)
            if events: st.dataframe(event_rows(events), use_container_width=True, hide_index=True)
