import streamlit as st
from src.services.api_client import api, ApiError
from src.ui.components import section_title


def _handle_response(response: dict) -> None:
    st.session_state.ingestion_id = response["ingestion_id"]
    st.success(response.get("message", "Logs processed successfully."))
    cols = st.columns(3)
    cols[0].metric("INGESTION ID", response["ingestion_id"][:12] + "…")
    cols[1].metric("EVENTS PROCESSED", response.get("event_count", 0))
    cols[2].metric("STATUS", response.get("status", "processed").upper())
    st.code(response["ingestion_id"], language=None)
    st.info("Ingestion ID saved to this session. Open Investigation, Event Explorer, or Incident Report from the navigation console.")


def render_ingestion() -> None:
    st.markdown("<div class='eyebrow'>DATA PIPELINE / ACQUIRE TELEMETRY</div>", unsafe_allow_html=True)
    section_title("LOG INGESTION CONSOLE")
    mode = st.radio("INPUT MODE", ["File upload", "Paste raw logs"], horizontal=True)
    if mode == "File upload":
        file = st.file_uploader("DROP .TXT, .LOG OR .JSON TELEMETRY", type=["txt", "log", "json"])
        st.caption("Backend validation allows TXT, LOG, and JSON files up to its configured upload limit.")
        if st.button("ANALYZE FILE", disabled=file is None):
            if file is None: return
            try:
                with st.spinner("Parsing, normalizing, and correlating telemetry…"):
                    _handle_response(api.upload_file(file.name, file.getvalue(), file.type))
            except ApiError as exc: st.error(str(exc))
    else:
        logs = st.text_area("RAW LOG STREAM", height=270, placeholder="> Paste security logs here…")
        if st.button("ANALYZE LOG STREAM", disabled=not logs.strip()):
            try:
                with st.spinner("Parsing, normalizing, and correlating telemetry…"):
                    _handle_response(api.ingest_text(logs))
            except ApiError as exc: st.error(str(exc))
