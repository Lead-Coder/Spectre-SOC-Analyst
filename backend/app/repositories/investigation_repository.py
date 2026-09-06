investigation_repositoryfrom sqlalchemy.orm import Session

from app.models.ingestion import Ingestion

from app.models.security_event import (
    SecurityEventModel,
)

from app.models.incident import IncidentModel

from app.schemas.event import SecurityEvent

from app.schemas.incident import (
    IncidentCandidate,
)


class InvestigationRepository:

    # --------------------------------
    # INGESTION
    # --------------------------------

    def create_ingestion(
        self,
        db: Session,
        source: str,
        input_type: str,
        original_filename: str | None,
        event_count: int,
    ) -> Ingestion:

        ingestion = Ingestion(
            source=source,
            input_type=input_type,
            original_filename=original_filename,
            event_count=event_count,
            status="processed",
        )

        db.add(ingestion)

        db.flush()

        return ingestion

    # --------------------------------
    # EVENTS
    # --------------------------------

    def save_events(
        self,
        db: Session,
        ingestion_id: str,
        events: list[SecurityEvent],
    ) -> None:

        models = []

        for event in events:

            model = SecurityEventModel(
                event_id=event.event_id,
                ingestion_id=ingestion_id,
                timestamp=event.timestamp,
                source=event.source,
                event_type=event.event_type,
                action=event.action,
                status=event.status,
                username=event.username,
                source_ip=event.source_ip,
                destination_ip=event.destination_ip,
                source_port=event.source_port,
                destination_port=event.destination_port,
                hostname=event.hostname,
                resource=event.resource,
                message=event.message,
                severity=event.severity,
                raw_data=event.raw_data,
                anomaly_score=event.anomaly_score,
                is_anomaly=event.is_anomaly,
                anomaly_reasons=(
                    event.anomaly_reasons
                ),
            )

            models.append(model)

        db.add_all(models)

    # --------------------------------
    # INCIDENTS
    # --------------------------------

    def save_incidents(
        self,
        db: Session,
        ingestion_id: str,
        incidents: list[IncidentCandidate],
    ) -> None:

        models = []

        for incident in incidents:

            model = IncidentModel(
                incident_id=incident.incident_id,
                ingestion_id=ingestion_id,
                created_at=incident.created_at,
                status=incident.status,
                severity=incident.severity,
                event_count=incident.event_count,
                suspicious_event_count=(
                    incident.suspicious_event_count
                ),
                source_ips=incident.source_ips,
                usernames=incident.usernames,
                hostnames=incident.hostnames,
                anomaly_score=incident.anomaly_score,
                incident_type=incident.incident_type,
                summary=incident.summary,
                evidence=incident.evidence,
                event_ids=[
                    event.event_id
                    for event in incident.events
                ],
            )

            models.append(model)

        db.add_all(models)

    # --------------------------------
    # READ
    # --------------------------------

    def get_ingestion(
        self,
        db: Session,
        ingestion_id: str,
    ) -> Ingestion | None:

        return (
            db.query(Ingestion)
            .filter(
                Ingestion.id
                == ingestion_id
            )
            .first()
        )

    def get_events(
        self,
        db: Session,
        ingestion_id: str,
    ) -> list[SecurityEventModel]:

        return (
            db.query(SecurityEventModel)
            .filter(
                SecurityEventModel.ingestion_id
                == ingestion_id
            )
            .order_by(
                SecurityEventModel.timestamp
            )
            .all()
        )

    def get_incidents(
        self,
        db: Session,
        ingestion_id: str,
    ) -> list[IncidentModel]:

        return (
            db.query(IncidentModel)
            .filter(
                IncidentModel.ingestion_id
                == ingestion_id
            )
            .order_by(
                IncidentModel.created_at
            )
            .all()
        )


repository = InvestigationRepository()