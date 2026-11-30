from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI

import app.models
from app.api.routes import audit, evaluation, health, incidents, ingestion, investigation, rag
from app.core.auth import require_user
from app.core.config import settings
from app.core.database import Base, SessionLocal, engine
from app.models.investigation import InvestigationRun
from datetime import datetime, timezone


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    with SessionLocal.begin() as db:
        db.query(InvestigationRun).filter(InvestigationRun.status.in_(("queued", "running"))).update({
            "status": "failed", "completed_at": datetime.now(timezone.utc),
            "result": {"errors": ["Investigation interrupted by an API restart."]},
        })
    yield


app = FastAPI(title=settings.PROJECT_NAME, version=settings.app_version, lifespan=lifespan)

for routes in (health, ingestion, incidents, rag, investigation, evaluation, audit):
    app.include_router(routes.router, prefix=settings.API_V1_PREFIX,
                       dependencies=[] if routes is health else [Depends(require_user)])


@app.get("/")
def root():
    return {"message": settings.PROJECT_NAME + " API"}
