from typing import Any
import streamlit as st
from src.services.api_client import api, ApiError


def render_brand(compact: bool = False) -> None:
    if compact:
        st.markdown("<div class='brand'><div class='brand-kicker'>THREAT INTELLIGENCE</div><div class='brand-title'>SPECTRE</div><div class='brand-sub'>AI INCIDENT INVESTIGATOR</div></div>", unsafe_allow_html=True)
    else:
        st.markdown("<div class='hero'><div class='eyebrow'>SECURITY OPERATIONS / LIVE CONSOLE</div><h1>SPECTRE SOC</h1><p>Correlate. Investigate. Contain.<span class='cursor'>_</span></p></div>", unsafe_allow_html=True)


def render_status_indicator() -> None:
    if st.button("CHECK API LINK", key="health_check"):
        try:
            api.health()
            st.session_state.api_online = True
        except ApiError:
            st.session_state.api_online = False
    status = st.session_state.api_online
    label = "● BACKEND LINK ONLINE" if status else "○ BACKEND LINK UNVERIFIED" if status is None else "● BACKEND LINK OFFLINE"
    cls = "status-online" if status is True else "status-offline" if status is False else "status-offline"
    st.markdown(f"<div class='{cls}'>{label}</div>", unsafe_allow_html=True)


def severity_badge(value: str | None) -> str:
    severity = (value or "unknown").lower()
    return f"<span class='severity sev-{severity}'>{severity}</span>"


def section_title(title: str) -> None:
    st.markdown(f"<div class='section-title'>{title}</div>", unsafe_allow_html=True)


def hud_kpi(label: str, value: Any, severity: str = "") -> None:
    st.markdown(f"<div class='hud-card'><div class='kpi-label'>{label}</div><div class='kpi-value {severity}'>{value}</div></div>", unsafe_allow_html=True)


def require_ingestion_id(key: str = "ingestion_selector") -> str:
    current = st.session_state.ingestion_id
    ingestion_id = st.text_input("INGESTION ID", value=current, key=key, placeholder="Paste an ingestion ID")
    if ingestion_id and ingestion_id != current:
        st.session_state.ingestion_id = ingestion_id.strip()
    return st.session_state.ingestion_id


def event_rows(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"Timestamp": e.get("timestamp"), "Type": e.get("event_type"), "Severity": e.get("severity"), "User": e.get("username"), "Source IP": e.get("source_ip"), "Status": e.get("status"), "Anomaly": "YES" if e.get("is_anomaly") else "NO", "Score": e.get("anomaly_score"), "Message": e.get("message")} for e in events]
