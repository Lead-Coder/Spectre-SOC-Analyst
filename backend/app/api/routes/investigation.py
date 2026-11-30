import os

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import AnalystReview, InvestigationRun
from app.repositories.investigation_repository import repository
from app.services.question_service import answer_question
from app.services.similarity_service import similar_incidents
from app.services.investigation_service import build_evidence, create_run, execute_run, serialize_run

router = APIRouter(prefix="/investigation", tags=["AI Investigation"])


@router.post("/{incident_id}", status_code=202)
def investigate_incident(incident_id: str, background: BackgroundTasks, db: Session = Depends(get_db)):
    try:
        run = create_run(db, incident_id)
    except RuntimeError:
        raise HTTPException(409, "An investigation is already active.") from None
    except LookupError:
        raise HTTPException(404, "Incident not found.") from None
    background.add_task(execute_run, run["run_id"])
    return run


@router.get("/runs/{run_id}")
def get_run(run_id: str, db: Session = Depends(get_db)):
    run = db.get(InvestigationRun, run_id)
    if not run:
        raise HTTPException(404, "Investigation run not found.")
    return serialize_run(run)


@router.get("/{incident_id}/runs")
def list_runs(incident_id: str, limit: int = Query(50, ge=1, le=200),
              offset: int = Query(0, ge=0), db: Session = Depends(get_db)):
    return [
        {"run_id": run.run_id, "status": run.status, "created_at": run.created_at,
         "completed_at": run.completed_at}
        for run in db.query(InvestigationRun).filter_by(incident_id=incident_id)
        .order_by(InvestigationRun.created_at.desc(), InvestigationRun.run_id)
        .offset(offset).limit(limit)
    ]


@router.get("/{incident_id}/evidence")
def get_evidence(incident_id: str, db: Session = Depends(get_db)):
    incident = repository.get_incident_by_id(db, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found.")
    records = repository.get_incident_events(db, incident)
    events, timeline, graph = build_evidence(records)
    for event, record in zip(events, records):
        event["message"] = record.message
    return {"incident_id": incident_id, "events": events, "timeline": timeline, "attack_graph": graph}

WorkflowStatus = Literal["new", "under_review", "investigating", "action_required", "resolved", "false_positive"]


class ReviewRequest(BaseModel):
    status: WorkflowStatus
    note: str = Field(max_length=4000)


@router.get("/{incident_id}/review")
def get_review(incident_id: str, db: Session = Depends(get_db)):
    if not repository.get_incident_by_id(db, incident_id):
        raise HTTPException(404, "Incident not found.")
    entries = (db.query(AnalystReview).filter_by(incident_id=incident_id)
               .order_by(AnalystReview.id.desc()).limit(200).all())
    return {"status": entries[0].status if entries else "new",
            "history": [{"timestamp": entry.created_at, "status": entry.status, "note": entry.note}
                        for entry in entries]}


@router.post("/{incident_id}/review", status_code=201)
def add_review(incident_id: str, review: ReviewRequest, db: Session = Depends(get_db)):
    if not repository.get_incident_by_id(db, incident_id):
        raise HTTPException(404, "Incident not found.")
    if review.status in {"resolved", "false_positive"} and not review.note.strip():
        raise HTTPException(422, "Enter a reason for closing the incident.")
    db.add(AnalystReview(incident_id=incident_id, status=review.status, note=review.note.strip()))
    db.commit()
    return {"status": review.status}

@router.get("/{incident_id}/similar")
def similarity(incident_id: str, limit: int = Query(5, ge=1, le=20), db: Session = Depends(get_db)):
    if not repository.get_incident_by_id(db, incident_id):
        raise HTTPException(404, "Incident not found.")
    try:
        matches = similar_incidents(incident_id, limit)
    except Exception:
        raise HTTPException(503, "Incident similarity index unavailable.") from None
    return [match for match in matches if repository.get_incident_by_id(db, match["incident_id"])]

class IncidentQuestion(BaseModel):
    question: str = Field(min_length=5, max_length=500)


@router.post("/{incident_id}/question")
def ask_question(incident_id: str, prompt: IncidentQuestion, db: Session = Depends(get_db)):
    if os.getenv("SOC_ENABLE_QUESTIONS") != "1":
        raise HTTPException(503, "Incident questions are disabled.")
    incident = repository.get_incident_by_id(db, incident_id)
    if not incident:
        raise HTTPException(404, "Incident not found.")
    events, _, _ = build_evidence(repository.get_incident_events(db, incident))
    if not events:
        raise HTTPException(422, "This incident has no evidence.")
    category = incident.incident_type
    db.rollback()
    try:
        return answer_question(prompt.question, events, category)
    except Exception:
        raise HTTPException(503, "The incident question service is unavailable.") from None
