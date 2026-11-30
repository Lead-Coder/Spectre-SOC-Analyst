import streamlit as st

from src.services.api_client import api, ApiError


def render_intelligence():
    st.title("Threat intelligence")
    st.caption("Search the local cybersecurity knowledge base.")
    with st.form("threat-intelligence"):
        query = st.text_input("Search", max_chars=500)
        scope = st.selectbox("Knowledge", ["All", "General", "MITRE ATT&CK"])
        submitted = st.form_submit_button("Search")
    if submitted and len(query.strip()) >= 3:
        try:
            matches = api.search(query.strip(), {"All": None, "General": "general",
                                               "MITRE ATT&CK": "mitre"}[scope])["results"]
        except ApiError as error:
            st.error(str(error))
            return
        if not matches:
            st.info("No indexed excerpts met the relevance threshold.")
        for row in matches:
            metadata = row["metadata"]
            st.subheader(metadata.get("title") or metadata.get("source") or "Knowledge excerpt")
            st.caption(f'Similarity {row["score"]:.3f}')
            st.text(row["content"])
            if (metadata.get("source_url") or "").startswith("https://"):
                st.link_button("Source", metadata["source_url"])
    elif submitted:
        st.warning("Enter at least three characters.")


def render_health():
    st.title("System health")
    try:
        st.json(api.health())
        st.json(api.dependencies())
    except ApiError as error:
        st.error(str(error))


def render_audit():
    st.title("Operations history")
    incident_id = st.text_input("Incident ID", max_chars=64)
    try:
        rows = api.audit(incident_id.strip())
        if rows:
            st.dataframe(rows, hide_index=True)
        else:
            st.info("No operations match this filter.")
    except ApiError as error:
        st.error(str(error))
