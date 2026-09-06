from fastapi import FastAPI

from app.core.database import (
    Base,
    engine,
)

# IMPORTANT:
# Import models before create_all
import app.models

from app.api.routes.health import (
    router as health_router,
)

from app.api.routes.ingestion import (
    router as ingestion_router,
)

from app.api.routes.incidents import (
    router as incidents_router,
)
from app.api.routes.rag import (
    router as rag_router,
)


Base.metadata.create_all(
    bind=engine
)


app = FastAPI(
    title=(
        "AI Cybersecurity "
        "Incident Investigator"
    ),
    version="0.1.0",
)


app.include_router(
    health_router,
    prefix="/api/v1",
)

app.include_router(
    ingestion_router,
    prefix="/api/v1",
)

app.include_router(
    incidents_router,
    prefix="/api/v1",
)

app.include_router(
    rag_router,
    prefix="/api/v1",
)


@app.get("/")
def root():

    return {
        "message": (
            "AI Cybersecurity "
            "Incident Investigator API"
        )
    }