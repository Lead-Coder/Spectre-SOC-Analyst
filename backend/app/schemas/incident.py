from datetime import datetime

from pydantic import BaseModel, Field

from app.schemas.event import SecurityEvent


class IncidentCandidate(BaseModel):
    incident_id: str

    created_at: datetime

    status: str = "candidate"

    severity: str = "unknown"

    event_count: int = 0

    suspicious_event_count: int = 0

    source_ips: list[str] = Field(default_factory=list)
    usernames: list[str] = Field(default_factory=list)
    hostnames: list[str] = Field(default_factory=list)

    events: list[SecurityEvent] = Field(
        default_factory=list
    )

    anomaly_score: float | None = None

    incident_type: str | None = None

    summary: str | None = None

    evidence: list[str] = Field(
        default_factory=list
    )
    detection: dict = Field(default_factory=dict)
