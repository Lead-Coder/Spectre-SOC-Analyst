import json

import streamlit as st

from src.services.report_export import build_pdf
from src.services.api_client import api, ApiError
from src.ui.components import require_ingestion_id
from src.visualizations import attack_timeline


@st.fragment(run_every=3)
def active_run(incident_id):
    try:
        runs = api.runs(incident_id)
        ids = [run["run_id"] for run in runs]
        if st.button("Start investigation", type="primary",
                     disabled=any(run["status"] in {"queued", "running"} for run in runs)):
            api.start_run(incident_id)
            st.rerun(scope="app")
        if not ids:
            st.info("No investigation runs yet.")
            return
        labels = {run["run_id"]: f'{run["created_at"]} ? {run["status"]}' for run in runs}
        selected = st.selectbox("Investigation run", ids, format_func=labels.get,
                                key=f"run-{incident_id}")
        result = api.run(selected)
    except ApiError as error:
        st.error(str(error))
        return
    st.caption(f'Run {selected} ? {result["status"]}')
    for error in result.get("errors", []):
        st.warning(error)
    for stage, field in (("triage_stage", "triage"), ("investigation_stage", "investigation"),
                         ("response_stage", "response"), ("validation_stage", "validation")):
        duration = result.get("timings", {}).get(stage)
        if field in result:
            with st.expander(f'{field.title()} ? {duration or 0:.2f} s'):
                st.json(result[field], expanded=False)
    report = result.get("report")
    if not report:
        return
    st.subheader("Executive summary")
    st.text(report["response"]["executive_summary"])
    findings, response, intel = st.tabs(["Findings", "Recommendations", "Threat intelligence"])
    with findings:
        for item in report["investigation"]["findings"]:
            st.text(item["description"])
            st.caption(", ".join(item["event_ids"]))
        st.json(report["investigation"].get("missing_evidence", []))
        st.json(report.get("mitre_mappings", []), expanded=False)
    with response:
        for action in report["response"]["recommendations"]:
            st.text(f'{action["priority"].title()} ? {action["title"]}')
            st.text(action["description"])
    with intel:
        for source in report["knowledge"]:
            st.text(source["metadata"].get("title", "Knowledge excerpt"))
            st.text(source["content"])
    from src.visualizations import render_attack_graph
    render_attack_graph(report["attack_graph"], f"report-graph-{selected}")
    st.download_button("Download JSON report", json.dumps(result, indent=2),
                       f"investigation-{selected}.json", "application/json")
    if st.button("Prepare PDF", key=f"pdf-{selected}"):
        st.session_state["prepared_pdf"] = (selected, build_pdf(result))
    prepared = st.session_state.get("prepared_pdf")
    if prepared and prepared[0] == selected:
        st.download_button("Download PDF", prepared[1], f"investigation-{selected}.pdf",
                           "application/pdf", on_click="ignore")


def render_investigation():
    st.title("Investigation workspace")
    ingestion_id = require_ingestion_id("investigation_ingestion_id")
    if not ingestion_id:
        return
    try:
        candidates = api.incidents(ingestion_id)["incidents"]
        if not candidates:
            st.info("No incident candidates in this ingestion.")
            return
        options = {incident["incident_id"]: incident for incident in candidates}
        selected = st.selectbox("Incident", list(options), format_func=lambda key: (
            f'{options[key]["summary"]} ? {key[:8]}'))
        incident = options[selected]
        evidence = api.evidence(selected)
    except ApiError as error:
        st.error(str(error))
        return
    detection = incident.get("detection") or {}
    metrics = st.columns(4)
    for col, (label, value) in zip(metrics, {
        "Severity": incident["severity"].title(), "Risk score": detection.get("risk_score", "Unavailable"),
        "Evidence confidence": detection.get("confidence", "Unavailable"),
        "Supporting events": incident["event_count"],
    }.items()):
        col.metric(label, value)
    st.code(selected)
    run, signals, timeline, graph, review, similarity = st.tabs(
        ["Investigation", "Detection", "Timeline and evidence", "Evidence graph", "Analyst review", "Similar incidents"])
    with run:
        active_run(selected)
    with signals:
        st.json(detection, expanded=False)
    with timeline:
        st.plotly_chart(attack_timeline(evidence["events"]), use_container_width=True)
        rows = evidence["timeline"]
        st.dataframe(rows, hide_index=True)
        if rows:
            event_id = st.selectbox("Evidence reference", [row["event_id"] for row in rows])
            event = next(row for row in evidence["events"] if row["event_id"] == event_id)
            st.code(event.get("message") or "", language=None)
            st.json(event, expanded=False)
    with graph:
        from src.visualizations import render_attack_graph
        render_attack_graph(evidence["attack_graph"], f"evidence-graph-{selected}")
    with st.expander("Ask about this incident"):
        st.caption("Questions use the configured model and bounded, sanitized incident evidence.")
        with st.form(f"question-{selected}"):
            question = st.text_input("Question", max_chars=500)
            if st.form_submit_button("Ask") and len(question.strip()) >= 5:
                try:
                    result = api.ask(selected, question.strip())
                    if result.get("answer"):
                        st.text(result["answer"])
                        st.caption(", ".join(result["event_ids"]))
                    st.caption(result["uncertainty"])
                except ApiError as error:
                    st.error(str(error))
    with review:
        render_review(selected)
    with similarity:
        st.caption("Similarity compares sanitized detection patterns. It does not establish a common attacker.")
        if st.button("Find similar incidents"):
            try:
                rows = api.similar(selected)
                if rows:
                    st.dataframe(rows, hide_index=True)
                else:
                    st.info("No indexed historical matches.")
            except ApiError as error:
                st.error(str(error))


def render_review(incident_id):
    try:
        review = api.review(incident_id)
        with st.form(f"review-{incident_id}"):
            statuses = ["new", "under_review", "investigating", "action_required", "resolved", "false_positive"]
            status = st.selectbox("Workflow status", statuses, index=statuses.index(review["status"]))
            note = st.text_area("Analyst note or resolution reason", max_chars=4000)
            if st.form_submit_button("Save analyst review"):
                api.update_review(incident_id, status, note)
                st.rerun()
        if review["history"]:
            st.dataframe(review["history"], hide_index=True)
    except ApiError as error:
        st.error(str(error))
