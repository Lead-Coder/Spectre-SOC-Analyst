from contextlib import asynccontextmanager

from fastapi import FastAPI

import app.models
from app.api.routes import health, incidents, ingestion, investigation, rag
from app.core.config import settings
from app.core.database import Base, engine


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(title=settings.PROJECT_NAME, version=settings.app_version, lifespan=lifespan)

for routes in (health, ingestion, incidents, rag, investigation):
    app.include_router(routes.router, prefix=settings.API_V1_PREFIX)


@app.get("/")
def root():
    return {"message": settings.PROJECT_NAME + " API"}
