from datetime import datetime
from typing import Any

from pydantic import BaseModel


class SecurityEvent(BaseModel):
    event_id: str

    timestamp: datetime | None = None

    source: str = "unknown"
    event_type: str = "unknown"

    action: str | None = None
    status: str | None = None

    username: str | None = None

    source_ip: str | None = None
    destination_ip: str | None = None

    source_port: int | None = None
    destination_port: int | None = None

    hostname: str | None = None

    resource: str | None = None

    message: str

    severity: str = "unknown"

    raw_data: dict[str, Any] | None = None

    anomaly_score: float | None = None
    is_anomaly: bool = False

    anomaly_reasons: list[str] = []