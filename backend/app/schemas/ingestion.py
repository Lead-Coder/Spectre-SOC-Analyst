from pydantic import BaseModel


class IngestionResponse(BaseModel):
    ingestion_id: str

    filename: str | None

    input_type: str

    event_count: int

    status: str

    message: str


class PasteLogRequest(BaseModel):
    logs: str