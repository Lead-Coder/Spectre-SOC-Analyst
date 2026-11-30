from fastapi import APIRouter, Depends, Query
from sqlalchemy import literal, select, union_all
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.ingestion import Ingestion
from app.models.investigation import AnalystReview, InvestigationRun

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("")
def audit_events(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                 incident_id: str | None = None, db: Session = Depends(get_db)):
    events = union_all(
        select(Ingestion.created_at.label("timestamp"), literal("ingestion").label("operation"),
               Ingestion.id.label("reference"), literal(None).label("incident_id"),
               Ingestion.status.label("outcome")),
        select(InvestigationRun.created_at, literal("investigation_requested"),
               InvestigationRun.run_id, InvestigationRun.incident_id, literal("queued")),
        select(InvestigationRun.completed_at, literal("investigation_finished"),
               InvestigationRun.run_id, InvestigationRun.incident_id, InvestigationRun.status)
        .where(InvestigationRun.completed_at.is_not(None)),
        select(AnalystReview.created_at, literal("analyst_review"),
               AnalystReview.incident_id, AnalystReview.incident_id, AnalystReview.status),
    ).subquery()
    query = select(events)
    if incident_id:
        query = query.where(events.c.incident_id == incident_id)
    query = query.order_by(events.c.timestamp.desc(), events.c.reference, events.c.operation)
    return [dict(row) for row in db.execute(query.limit(limit).offset(offset)).mappings()]
