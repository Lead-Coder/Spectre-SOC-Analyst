from datetime import datetime, timezone

from fastapi import APIRouter
from sqlalchemy import text

from app.core.config import settings
from app.core.database import engine
from app.rag.vector_store import collection_exists

router = APIRouter(prefix="/health", tags=["Health"])


@router.get("")
def health_check():
    return {"status": "healthy", "application": settings.PROJECT_NAME,
            "version": settings.app_version, "timestamp": datetime.now(timezone.utc)}


@router.get("/dependencies")
def dependencies():
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        database = "ready"
    except Exception:
        database = "unavailable"

    try:
        qdrant = "ready" if collection_exists() else "not_indexed"
    except Exception:
        qdrant = "unavailable"
    return {"database": database, "qdrant": qdrant}
