import streamlit as st

from src.services.api_client import ApiError, api


def render_evaluation():
    st.title("Detection benchmarks")
    st.caption("Event-level evaluation on the bundled synthetic fixture. This evaluation makes no model requests.")
    try:
        if st.button("Run synthetic evaluation", type="primary"):
            with st.spinner("Evaluating the detection pipeline"):
                api.evaluate()
        runs = api.evaluations()
    except ApiError as error:
        st.error(str(error))
        return
    if not runs:
        st.info("No saved evaluations.")
        return
    selected = st.selectbox("Evaluation run", runs, format_func=lambda run: str(run["created_at"]))
    metrics = selected["metrics"]
    st.caption(f'{metrics["events"]} normalized events ? {metrics["detection_seconds"]:.3f} seconds')
    st.dataframe(metrics["methods"], hide_index=True)
    st.caption("This fixture measures coverage of constructed scenarios. Generalization requires additional datasets.")
