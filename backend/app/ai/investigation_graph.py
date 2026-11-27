import logging
from time import perf_counter

from langgraph.graph import END, START, StateGraph

from app.ai.agents import run_investigation_agent, run_response_agent, run_triage_agent
from app.ai.state import InvestigationState
from app.rag.query_builder import build_investigation_query
from app.services.rag_service import rag_service

logger = logging.getLogger(__name__)


def validate_references(items, allowed):
    valid, rejected = [], 0
    for item in items:
        target = valid if item["event_ids"] and set(item["event_ids"]) <= allowed else None
        if target is None:
            rejected += 1
        else:
            valid.append(item)
    return valid, rejected


def triage(state):
    if not state["events"]:
        raise ValueError("Missing incident evidence.")
    output = run_triage_agent({"incident": state["incident"], "events": state["events"]})
    allowed = {event["event_id"] for event in state["events"]}
    output["indicators"], rejected = validate_references(output["indicators"], allowed)
    return {"triage": output, "validation": {"rejected_items": rejected}}


def investigate(state):
    query = build_investigation_query(state["incident"], state["events"])
    knowledge = []
    errors = []
    try:
        knowledge = rag_service.search(query, top_k=5, knowledge_type="general")
        knowledge += rag_service.search(query, top_k=5, knowledge_type="mitre")
    except Exception:
        errors.append("Threat intelligence retrieval failed.")
    output = run_investigation_agent({
        "incident": state["incident"], "triage": state["triage"],
        "timeline": state["timeline"], "events": state["events"], "knowledge": knowledge,
    })
    allowed = {event["event_id"] for event in state["events"]}
    rejected = state["validation"]["rejected_items"]
    for key in ("findings", "hypotheses", "attack_chain"):
        output[key], count = validate_references(output[key], allowed)
        rejected += count
    available_sources = {item["metadata"]["chunk_id"] for item in knowledge
                         if "chunk_id" in item["metadata"]}
    cited = output["source_ids"]
    output["source_ids"] = [source for source in cited if source in available_sources]
    rejected += len(cited) - len(output["source_ids"])
    return {"investigation": output, "knowledge": knowledge, "errors": errors,
            "validation": {"rejected_items": rejected}}


def respond(state):
    return {"response": run_response_agent({
        "incident": state["incident"], "triage": state["triage"],
        "investigation": state["investigation"],
    })}


def validate(state):
    response = state["response"].copy()
    allowed = {event_id for item in state["investigation"]["findings"]
               for event_id in item["event_ids"]}
    response["recommendations"], rejected = validate_references(response["recommendations"], allowed)
    validation = {"rejected_items": rejected + state["validation"]["rejected_items"],
                  "scope": "Reference integrity only. Findings require analyst review."}
    status = "partial" if state["errors"] or validation["rejected_items"] else "completed"
    return {"status": status, "validation": validation, "response": response, "final_report": {
        "incident_id": state["incident"]["incident_id"], "overview": state["incident"],
        "triage": state["triage"], "investigation": state["investigation"],
        "response": response, "timeline": state["timeline"], "knowledge": state["knowledge"],
        "validation": validation,
    }}


def track(name, operation):
    def node(state):
        start = perf_counter()
        try:
            result = operation(state)
        except Exception as error:
            logger.warning("investigation_stage_failed run_id=%s stage=%s error_type=%s",
                           state["run_id"], name, type(error).__name__)
            result = {
                "status": "partial" if state.get("triage") else "failed",
                "errors": [*state["errors"], f"{name} failed ({type(error).__name__})."],
            }
        return {**result, "timings": {**state["timings"], name: perf_counter() - start}}
    return node


def build_investigation_graph():
    graph = StateGraph(InvestigationState)
    stages = [("triage_stage", triage), ("investigation_stage", investigate),
              ("response_stage", respond), ("validation_stage", validate)]
    for name, operation in stages:
        graph.add_node(name, track(name, operation))
    graph.add_edge(START, stages[0][0])
    for (name, _), (next_name, _) in zip(stages, stages[1:]):
        def next_stage(state, destination=next_name):
            return destination if state["status"] == "running" else END
        graph.add_conditional_edges(name, next_stage, [next_name, END])
    graph.add_edge(stages[-1][0], END)
    return graph.compile()


investigation_graph = build_investigation_graph()
