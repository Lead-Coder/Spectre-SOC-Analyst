from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.investigation import EvaluationRun
from app.services.evaluation_service import evaluate_detection

router = APIRouter(prefix="/evaluation", tags=["Evaluation"])


@router.get("")
def history(db: Session = Depends(get_db)):
    return [serialize(row) for row in db.query(EvaluationRun).order_by(EvaluationRun.id.desc()).limit(30)]


@router.post("", status_code=201)
def evaluate(db: Session = Depends(get_db)):
    row = EvaluationRun(created_at=datetime.now(timezone.utc), metrics=evaluate_detection())
    db.add(row)
    db.flush()
    result = serialize(row)
    db.commit()
    return result


def serialize(row):
    return {"id": row.id, "created_at": row.created_at, "metrics": row.metrics}
