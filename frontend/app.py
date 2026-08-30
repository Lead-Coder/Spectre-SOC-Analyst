import streamlit as st

from src.config import APP_TITLE
from src.ui.styles import inject_global_styles
from src.ui.components import render_brand, render_status_indicator
from src.pages.dashboard import render_dashboard
from src.pages.ingestion import render_ingestion
from src.pages.investigation import render_investigation
from src.pages.explorer import render_explorer
from src.pages.report import render_report


st.set_page_config(page_title=APP_TITLE, page_icon="[S]", layout="wide", initial_sidebar_state="expanded")
inject_global_styles()

if "ingestion_id" not in st.session_state:
    st.session_state.ingestion_id = ""
if "api_online" not in st.session_state:
    st.session_state.api_online = None

with st.sidebar:
    render_brand(compact=True)
    st.markdown("<div class='side-label'>NAVIGATION</div>", unsafe_allow_html=True)
    page = st.radio("Navigation", ["Dashboard", "Log Ingestion", "Investigation", "Event Explorer", "Incident Report"], key="page_nav", label_visibility="collapsed")
    st.markdown("<div class='side-spacer'></div>", unsafe_allow_html=True)
    render_status_indicator()
    if st.session_state.ingestion_id:
        st.markdown("<div class='session-box'><span>ACTIVE INGESTION</span><code>" + st.session_state.ingestion_id[:18] + "...</code></div>", unsafe_allow_html=True)

render_brand()

pages = {
    "Dashboard": render_dashboard,
    "Log Ingestion": render_ingestion,
    "Investigation": render_investigation,
    "Event Explorer": render_explorer,
    "Incident Report": render_report,
}
pages[page]()
