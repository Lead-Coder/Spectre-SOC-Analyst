import logging
from pathlib import Path
from tempfile import NamedTemporaryFile

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.database import get_db
from app.models.ingestion import Ingestion
from app.schemas.ingestion import IngestionResponse, PasteLogRequest
from app.services.ingestion_service import IngestionService

router = APIRouter(prefix="/ingestion", tags=["Ingestion"])
logger = logging.getLogger(__name__)


def process(operation, filename, input_type):
    try:
        ingestion_id, events, summary = operation()
    except ValueError:
        raise HTTPException(400, "Input must contain valid log records.") from None
    except Exception as error:
        logger.error("ingestion_failed error_type=%s", type(error).__name__)
        raise HTTPException(500, "Could not persist ingestion.") from None
    return IngestionResponse(
        ingestion_id=ingestion_id, filename=filename, input_type=input_type,
        event_count=len(events), summary=summary, status="processed", message="Logs processed successfully.",
    )


@router.post("/file", response_model=IngestionResponse)
def upload_log_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    filename = Path(file.filename or "").name
    extension = Path(filename).suffix.lower()
    if extension not in {".json", ".txt", ".log"}:
        raise HTTPException(400, "Only JSON, TXT and LOG files are allowed.")
    limit = settings.max_upload_size_mb * 1024 * 1024
    content = file.file.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(413, "Log input exceeds the configured size limit.")
    if not content.strip():
        raise HTTPException(400, "Log content cannot be empty.")
    input_type = extension[1:]
    with NamedTemporaryFile(suffix=extension, delete=False) as upload:
        upload.write(content)
    try:
        return process(
            lambda: IngestionService().process_file(db, upload.name, input_type, input_type, filename),
            filename, input_type,
        )
    finally:
        Path(upload.name).unlink(missing_ok=True)


@router.post("/text", response_model=IngestionResponse)
def ingest_pasted_logs(request: PasteLogRequest, db: Session = Depends(get_db)):
    if not request.logs.strip():
        raise HTTPException(400, "Log content cannot be empty.")
    if len(request.logs.encode("utf-8")) > settings.max_upload_size_mb * 1024 * 1024:
        raise HTTPException(413, "Log input exceeds the configured size limit.")
    return process(lambda: IngestionService().process_text(db, request.logs), None, "text")


@router.get("")
def ingestion_history(limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0),
                      db: Session = Depends(get_db)):
    return db.query(Ingestion).order_by(Ingestion.created_at.desc(), Ingestion.id).offset(offset).limit(limit).all()


@router.get("/{ingestion_id}")
def ingestion_details(ingestion_id: str, db: Session = Depends(get_db)):
    ingestion = db.get(Ingestion, ingestion_id)
    if not ingestion:
        raise HTTPException(404, "Ingestion not found.")
    return ingestion
