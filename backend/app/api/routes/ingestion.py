from pathlib import Path
from uuid import uuid4

from fastapi import APIRouter, File, HTTPException, UploadFile

from app.core.config import settings
from app.schemas.ingestion import (
    IngestionResponse,
    PasteLogRequest,
)
from app.services.ingestion_service import IngestionService


router = APIRouter(
    prefix="/ingestion",
    tags=["Ingestion"],
)

ingestion_service = IngestionService()

ALLOWED_EXTENSIONS = {
    ".json",
    ".txt",
    ".log",
}


@router.post(
    "/file",
    response_model=IngestionResponse,
)
async def upload_log_file(
    file: UploadFile = File(...),
):

    filename = file.filename or "unknown"

    extension = Path(filename).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=(
                "Unsupported file type. "
                "Only JSON, TXT and LOG files are allowed."
            ),
        )

    content = await file.read()

    max_size = (
        settings.max_upload_size_mb
        * 1024
        * 1024
    )

    if len(content) > max_size:
        raise HTTPException(
            status_code=413,
            detail=(
                f"File exceeds the maximum size "
                f"of {settings.max_upload_size_mb} MB."
            ),
        )

    upload_id = str(uuid4())

    upload_path = (
        Path(settings.upload_dir)
        / f"{upload_id}_{filename}"
    )

    upload_path.write_bytes(content)

    try:
        ingestion_id, events = (
            ingestion_service.process_file(
                str(upload_path),
                source=extension.lstrip("."),
            )
        )

    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not process file: {exc}",
        ) from exc

    return IngestionResponse(
        ingestion_id=ingestion_id,
        filename=filename,
        input_type=extension.lstrip("."),
        event_count=len(events),
        status="processed",
        message="Log file processed successfully.",
    )


@router.post(
    "/text",
    response_model=IngestionResponse,
)
async def ingest_pasted_logs(
    request: PasteLogRequest,
):

    if not request.logs.strip():
        raise HTTPException(
            status_code=400,
            detail="Log content cannot be empty.",
        )

    if len(request.logs.encode("utf-8")) > (
        settings.max_upload_size_mb * 1024 * 1024
    ):
        raise HTTPException(
            status_code=413,
            detail=(
                f"Log input exceeds the maximum size "
                f"of {settings.max_upload_size_mb} MB."
            ),
        )

    try:
        ingestion_id, events = (
            ingestion_service.process_text(
                request.logs,
            )
        )

    except Exception as exc:
        raise HTTPException(
            status_code=400,
            detail=f"Could not process logs: {exc}",
        ) from exc

    return IngestionResponse(
        ingestion_id=ingestion_id,
        filename=None,
        input_type="text",
        event_count=len(events),
        status="processed",
        message="Pasted logs processed successfully.",
    )