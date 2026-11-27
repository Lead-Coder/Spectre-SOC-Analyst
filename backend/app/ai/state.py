from typing import Any, TypedDict


class InvestigationState(TypedDict, total=False):
    run_id: str
    incident: dict[str, Any]
    events: list[dict[str, Any]]
    timeline: list[dict[str, Any]]
    triage: dict[str, Any]
    knowledge: list[dict[str, Any]]
    investigation: dict[str, Any]
    response: dict[str, Any]
    validation: dict[str, Any]
    final_report: dict[str, Any]
    timings: dict[str, float]
    errors: list[str]
    status: str
