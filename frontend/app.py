import streamlit as st

from src.services.api_client import api, ApiError
from src.config import APP_TITLE
from src.ui.styles import inject_global_styles
from src.ui.components import render_brand, render_status_indicator
from src.pages.evaluation import render_evaluation
from src.pages.dashboard import render_dashboard
from src.pages.ingestion import render_ingestion
from src.pages.investigation import render_investigation
from src.pages.explorer import render_explorer
from src.pages.intelligence import render_audit, render_intelligence, render_health


st.set_page_config(page_title=APP_TITLE, page_icon="[S]", layout="wide", initial_sidebar_state="expanded")
inject_global_styles()

if "ingestion_id" not in st.session_state:
    st.session_state.ingestion_id = ""
if "api_online" not in st.session_state:
    st.session_state.api_online = None

try:
    role = api.session()["role"]
except ApiError as error:
    st.title("SOC sign in")
    if "API error 401:" not in str(error):
        st.error(str(error))
        st.stop()
    with st.form("login"):
        username = st.text_input("Username")
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Sign in"):
            st.session_state.api_credentials = (username, password)
            try:
                api.session()
            except ApiError as login_error:
                st.session_state.pop("api_credentials", None)
                st.error(str(login_error))
            else:
                st.rerun()
    st.stop()

with st.sidebar:
    render_brand(compact=True)
    st.markdown("<div class='side-label'>NAVIGATION</div>", unsafe_allow_html=True)
    navigation = ["Dashboard", "Log Ingestion", "Investigation", "Event Explorer", "Threat Intelligence", "Benchmarks", "Operations History"]
    if role == "admin":
        navigation.append("System Health")
    page = st.radio("Navigation", navigation, key="page_nav", label_visibility="collapsed")
    if st.session_state.get("api_credentials") and st.button("Sign out"):
        st.session_state.pop("api_credentials", None)
        st.session_state.pop("prepared_pdf", None)
        st.session_state.ingestion_id = ""
        st.rerun()
    st.markdown("<div class='side-spacer'></div>", unsafe_allow_html=True)
    render_status_indicator()
    if st.session_state.ingestion_id:
        st.caption("Active ingestion")
        st.code(st.session_state.ingestion_id, language=None)

render_brand()

pages = {
    "Dashboard": render_dashboard,
    "Log Ingestion": render_ingestion,
    "Investigation": render_investigation,
    "Event Explorer": render_explorer,
    "Threat Intelligence": render_intelligence,
    "Benchmarks": render_evaluation,
    "Operations History": render_audit,
    "System Health": render_health,
}
pages[page]()
