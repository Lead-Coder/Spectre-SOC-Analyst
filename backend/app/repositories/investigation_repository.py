from sqlalchemy.orm import Session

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
                evidence=[*incident.evidence, {"detection": incident.detection}],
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

    def get_events(self, db: Session, ingestion_id: str, *, limit=None, offset=0, event_type=None):
        query = db.query(SecurityEventModel).filter_by(ingestion_id=ingestion_id)
        if event_type is not None:
            query = query.filter_by(event_type=event_type)
        return (query.order_by(SecurityEventModel.timestamp, SecurityEventModel.event_id)
                .offset(offset).limit(limit).all())

    def get_incidents(self, db: Session, ingestion_id: str, *, limit=None, offset=0, severity=None):
        query = db.query(IncidentModel).filter_by(ingestion_id=ingestion_id)
        if severity is not None:
            query = query.filter_by(severity=severity)
        return (query.order_by(IncidentModel.created_at, IncidentModel.incident_id)
                .offset(offset).limit(limit).all())

    def get_incident_by_id(self, db: Session, incident_id: str):
        return db.query(IncidentModel).filter_by(incident_id=incident_id).first()

    def get_incident_events(self, db: Session, incident: IncidentModel):
        return (
            db.query(SecurityEventModel)
            .filter(
                SecurityEventModel.ingestion_id == incident.ingestion_id,
                SecurityEventModel.event_id.in_(incident.event_ids or []),
            )
            .order_by(SecurityEventModel.timestamp, SecurityEventModel.event_id)
            .all()
        )


repository = InvestigationRepository()
