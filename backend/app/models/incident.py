from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
)

from sqlalchemy.orm import relationship

from app.core.database import Base


class IncidentModel(Base):

    __tablename__ = "incidents"

    incident_id = Column(
        String,
        primary_key=True,
    )

    ingestion_id = Column(
        String,
        ForeignKey(
            "ingestions.id",
            ondelete="CASCADE",
        ),
        nullable=False,
        index=True,
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(
            timezone.utc
        ),
        nullable=False,
    )

    status = Column(
        String,
        nullable=False,
        default="candidate",
    )

    severity = Column(
        String,
        nullable=False,
        default="unknown",
        index=True,
    )

    event_count = Column(
        Integer,
        default=0,
        nullable=False,
    )

    suspicious_event_count = Column(
        Integer,
        default=0,
        nullable=False,
    )

    source_ips = Column(
        JSON,
        nullable=True,
    )

    usernames = Column(
        JSON,
        nullable=True,
    )

    hostnames = Column(
        JSON,
        nullable=True,
    )

    anomaly_score = Column(
        Float,
        nullable=True,
    )

    incident_type = Column(
        String,
        nullable=True,
    )

    summary = Column(
        Text,
        nullable=True,
    )

    evidence = Column(
        JSON,
        nullable=True,
    )

    event_ids = Column(
        JSON,
        nullable=True,
    )

    ingestion = relationship(
        "Ingestion",
        back_populates="incidents",
    )