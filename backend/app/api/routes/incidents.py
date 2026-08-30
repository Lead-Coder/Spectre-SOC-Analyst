from fastapi import APIRouter, HTTPException

from app.services.incident_store import (
    incident_store,
)


router = APIRouter(
    prefix="/incidents",
    tags=["Incidents"],
)


@router.get("/{ingestion_id}/events")
async def get_events(
    ingestion_id: str,
):

    if not incident_store.exists(
        ingestion_id
    ):
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    events = incident_store.get_events(
        ingestion_id
    )

    return {
        "ingestion_id": ingestion_id,
        "event_count": len(events),
        "events": events,
    }


@router.get("/{ingestion_id}")
async def get_incidents(
    ingestion_id: str,
):

    if not incident_store.exists(
        ingestion_id
    ):
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    incidents = (
        incident_store.get_incidents(
            ingestion_id
        )
    )

    return {
        "ingestion_id": ingestion_id,

        "incident_count": len(
            incidents
        ),

        "incidents": incidents,
    }


@router.get(
    "/{ingestion_id}/summary"
)
async def get_summary(
    ingestion_id: str,
):

    if not incident_store.exists(
        ingestion_id
    ):
        raise HTTPException(
            status_code=404,
            detail="Ingestion not found.",
        )

    events = incident_store.get_events(
        ingestion_id
    )

    incidents = (
        incident_store.get_incidents(
            ingestion_id
        )
    )

    anomaly_count = sum(
        1
        for event in events
        if event.is_anomaly
    )

    severity_order = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "unknown": 0,
    }

    highest_severity = "unknown"

    for incident in incidents:

        if (
            severity_order[
                incident.severity
            ]
            > severity_order[
                highest_severity
            ]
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

        "incident_types": list(
            {
                incident.incident_type
                for incident in incidents
                if incident.incident_type
            }
        ),
    }