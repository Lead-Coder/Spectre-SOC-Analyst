from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import InvestigationRun
from app.repositories.investigation_repository import repository
from app.services.investigation_service import build_evidence, create_run, execute_run, serialize_run

router = APIRouter(prefix="/investigation", tags=["AI Investigation"])


@router.post("/{incident_id}", status_code=202)
def investigate_incident(incident_id: str, background: BackgroundTasks, db: Session = Depends(get_db)):
    try:
        run = create_run(db, incident_id)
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
    events, timeline, graph = build_evidence(repository.get_incident_events(db, incident))
    return {"incident_id": incident_id, "events": events, "timeline": timeline, "attack_graph": graph}
