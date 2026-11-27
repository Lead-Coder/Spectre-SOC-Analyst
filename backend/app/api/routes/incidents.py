from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
)

from sqlalchemy.orm import Session

from app.core.database import get_db

from app.repositories.investigation_repository import (
    repository,
)


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
)


@router.get("/{ingestion_id}/events")
def get_events(
    ingestion_id: str,
    db: Session = Depends(get_db),
    limit: int | None = Query(None, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    event_type: str | None = None,
):

    ingestion = (
        repository.get_ingestion(
            db,
            ingestion_id,
        )
    )

    if not ingestion:
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    events = repository.get_events(
        db,
        ingestion_id, limit=limit, offset=offset, event_type=event_type,
    )

    return {
        "ingestion_id": ingestion_id,
        "event_count": len(events),
        "events": [
            {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "source": event.source,
                "event_type": event.event_type,
                "action": event.action,
                "status": event.status,
                "username": event.username,
                "source_ip": event.source_ip,
                "destination_ip": (
                    event.destination_ip
                ),
                "source_port": (
                    event.source_port
                ),
                "destination_port": (
                    event.destination_port
                ),
                "hostname": event.hostname,
                "resource": event.resource,
                "message": event.message,
                "severity": event.severity,
                "raw_data": event.raw_data,
                "anomaly_score": (
                    event.anomaly_score
                ),
                "is_anomaly": (
                    event.is_anomaly
                ),
                "anomaly_reasons": (
                    event.anomaly_reasons
                    or []
                ),
            }
            for event in events
        ],
    }


@router.get("/{ingestion_id}")
def get_incidents(
    ingestion_id: str,
    db: Session = Depends(get_db),
    limit: int | None = Query(None, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    severity: str | None = None,
):

    ingestion = (
        repository.get_ingestion(
            db,
            ingestion_id,
        )
    )

    if not ingestion:
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    incidents = (
        repository.get_incidents(
            db,
            ingestion_id, limit=limit, offset=offset, severity=severity,
        )
    )

    return {
        "ingestion_id": ingestion_id,
        "incident_count": len(
            incidents
        ),
        "incidents": [
            {
                "incident_id": (
                    incident.incident_id
                ),
                "created_at": (
                    incident.created_at
                ),
                "status": incident.status,
                "severity": (
                    incident.severity
                ),
                "event_count": (
                    incident.event_count
                ),
                "suspicious_event_count": (
                    incident.suspicious_event_count
                ),
                "source_ips": (
                    incident.source_ips
                    or []
                ),
                "usernames": (
                    incident.usernames
                    or []
                ),
                "hostnames": (
                    incident.hostnames
                    or []
                ),
                "anomaly_score": (
                    incident.anomaly_score
                ),
                "incident_type": (
                    incident.incident_type
                ),
                "summary": incident.summary,
                "evidence": (
                    [item for item in incident.evidence or [] if isinstance(item, str)]
                ),
                "detection": next((item["detection"] for item in incident.evidence or []
                                   if isinstance(item, dict) and "detection" in item), None),
                "event_ids": (
                    incident.event_ids
                    or []
                ),
            }
            for incident in incidents
        ],
    }


@router.get(
    "/{ingestion_id}/summary"
)
def get_summary(
    ingestion_id: str,
    db: Session = Depends(get_db),
):

    ingestion = (
        repository.get_ingestion(
            db,
            ingestion_id,
        )
    )

    if not ingestion:
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    events = repository.get_events(
        db,
        ingestion_id,
    )

    incidents = (
        repository.get_incidents(
            db,
            ingestion_id,
        )
    )

    anomaly_count = sum(
        1
        for event in events
        if event.is_anomaly
    )

    severity_order = {
        "unknown": 0,
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    highest_severity = "unknown"

    for incident in incidents:

        if (
            severity_order.get(
                incident.severity,
                0,
            )
            > severity_order.get(
                highest_severity,
                0,
            )
        ):

            highest_severity = (
                incident.severity
            )

    return {
        "ingestion_id": ingestion_id,
        "total_events": len(events),
        "anomalous_events": anomaly_count,
        "incident_count": len(
            incidents
        ),
        "highest_severity": (
            highest_severity
        ),
        "incident_types": sorted(
            list(
                {
                    incident.incident_type
                    for incident in incidents
                    if incident.incident_type
                }
            )
        ),
    }