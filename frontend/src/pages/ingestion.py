from pathlib import Path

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
    st.json(response.get("summary", {}), expanded=False)
    if st.button("Open investigation workspace", on_click=lambda: st.session_state.update(page_nav="Investigation")):
        st.rerun()


def render_ingestion() -> None:
    st.markdown("<div class='eyebrow'>DATA PIPELINE / ACQUIRE TELEMETRY</div>", unsafe_allow_html=True)
    section_title("LOG INGESTION CONSOLE")
    try:
        history = api.ingestions()
    except ApiError as error:
        st.error(str(error))
        return
    if history:
        with st.expander("Ingestion history"):
            st.dataframe(history, hide_index=True)
            options = {item["id"]: item for item in history}
            selected = st.selectbox("Resume an ingestion", list(options), index=None)
            if selected and st.button("Use selected ingestion"):
                st.session_state.ingestion_id = selected
                st.rerun()
    demos = {
        "Mixed enterprise logs": "sample_security.json",
        "Credential compromise": "demo_credential.json",
        "Privileged activity across hosts": "demo_privileged.json",
        "Suspicious outbound transfer": "demo_outbound.json",
        "Web access and security audit": "demo_web.json",
        "Benign administrative changes": "demo_benign.json",
    }
    scenario = st.selectbox("Synthetic dataset", list(demos))
    if st.button("Load synthetic dataset"):
        fixture = Path(__file__).resolve().parents[3] / "backend" / "scripts" / demos[scenario]
        try:
            _handle_response(api.upload_file(fixture.name, fixture.read_bytes(), "application/json"))
        except (ApiError, OSError) as error:
            st.error(str(error))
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
