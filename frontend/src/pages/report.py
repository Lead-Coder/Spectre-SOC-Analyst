import json
import streamlit as st
from src.services.api_client import api, ApiError
from src.ui.components import section_title, require_ingestion_id, severity_badge


def render_report() -> None:
    st.markdown("<div class='eyebrow'>CASEWORK / INCIDENT REPORT</div>", unsafe_allow_html=True)
    ingestion_id = require_ingestion_id("report_id")
    if not ingestion_id: st.info("Enter an ingestion ID to generate its current backend-based report."); return
    try:
        with st.spinner("Compiling incident report from backend evidence…"):
            summary, response = api.summary(ingestion_id), api.incidents(ingestion_id)
    except ApiError as exc: st.error(str(exc)); return
    incidents = response.get("incidents", [])
    if not incidents: st.warning("No incident candidate is available to report for this ingestion."); return
    names = {f"{i.get('incident_id', 'unknown')[:12]} // {i.get('incident_type') or 'UNCLASSIFIED'}": i for i in incidents}
    choice = st.selectbox("INCIDENT CANDIDATE", list(names))
    incident = names[choice]
    st.markdown("<div class='hud-card'><div class='kpi-label'>INVESTIGATION REPORT / BACKEND-CORRELATED DATA</div><div class='kpi-value'>" + (incident.get("incident_id", "UNKNOWN")[:20]) + "</div>" + severity_badge(incident.get("severity")) + "</div>", unsafe_allow_html=True)
    section_title("INCIDENT OVERVIEW")
    o1, o2, o3, o4 = st.columns(4)
    o1.metric("INCIDENT ID", incident.get("incident_id", "—")[:12])
    o2.metric("SEVERITY", incident.get("severity", "unknown").upper())
    o3.metric("STATUS", incident.get("status", "candidate").upper())
    o4.metric("DETECTED", str(incident.get("created_at", "—"))[:19])
    section_title("LIKELY ATTACK")
    st.write(incident.get("incident_type") or "The current backend did not classify an incident type.")
    section_title("ATTACK CHAIN")
    for position, event in enumerate(incident.get("events", []), 1):
        st.markdown(f"`{position:02d}` **{event.get('event_type', 'unknown').upper()}** — {event.get('timestamp', 'unknown time')} — {event.get('message', '')}")
    section_title("AFFECTED ENTITIES")
    e1, e2, e3, e4 = st.columns(4)
    e1.markdown("**USERS**\n\n" + ("\n".join(incident.get("usernames", [])) or "—"))
    e2.markdown("**HOSTS**\n\n" + ("\n".join(incident.get("hostnames", [])) or "—"))
    e3.markdown("**IP ADDRESSES**\n\n" + ("\n".join(incident.get("source_ips", [])) or "—"))
    resources = sorted({str(e.get("resource")) for e in incident.get("events", []) if e.get("resource")})
    e4.markdown("**RESOURCES**\n\n" + ("\n".join(resources) or "—"))
    section_title("EVIDENCE & RISK ASSESSMENT")
    st.write(incident.get("summary") or "No summary was returned.")
    st.markdown("\n".join(f"- {item}" for item in incident.get("evidence", [])) or "- No explicit evidence strings returned.")
    st.caption(f"Correlated events: {incident.get('event_count', 0)} • anomalous events: {incident.get('suspicious_event_count', 0)} • aggregate anomaly score: {incident.get('anomaly_score', 'not available')}")
    section_title("FUTURE AI INVESTIGATION LAYER")
    st.info("Reserved for LangGraph/LLM enrichment: root cause, attack vector, MITRE ATT&CK techniques, threat intelligence, confidence score, and recommended remediation. These fields are intentionally marked as unavailable until the backend provides them.")
    report = {"backend_summary": summary, "incident": incident, "future_ai_fields": {"root_cause": None, "attack_vector": None, "mitre_attack": [], "threat_intelligence": None, "confidence_score": None, "recommended_remediation": []}}
    st.download_button("DOWNLOAD REPORT JSON", json.dumps(report, indent=2, default=str), file_name=f"incident-report-{incident.get('incident_id', 'case')}.json", mime="application/json")
