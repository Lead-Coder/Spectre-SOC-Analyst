from sqlalchemy import (
    Boolean,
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


class SecurityEventModel(Base):

    __tablename__ = "security_events"

    event_id = Column(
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

    timestamp = Column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    source = Column(
        String,
        nullable=False,
        default="unknown",
    )

    event_type = Column(
        String,
        nullable=False,
        default="unknown",
        index=True,
    )

    action = Column(
        String,
        nullable=True,
    )

    status = Column(
        String,
        nullable=True,
    )

    username = Column(
        String,
        nullable=True,
        index=True,
    )

    source_ip = Column(
        String,
        nullable=True,
        index=True,
    )

    destination_ip = Column(
        String,
        nullable=True,
    )

    source_port = Column(
        Integer,
        nullable=True,
    )

    destination_port = Column(
        Integer,
        nullable=True,
    )

    hostname = Column(
        String,
        nullable=True,
        index=True,
    )

    resource = Column(
        String,
        nullable=True,
    )

    message = Column(
        Text,
        nullable=False,
    )

    severity = Column(
        String,
        nullable=False,
        default="unknown",
        index=True,
    )

    raw_data = Column(
        JSON,
        nullable=True,
    )

    anomaly_score = Column(
        Float,
        nullable=True,
    )

    is_anomaly = Column(
        Boolean,
        default=False,
        nullable=False,
        index=True,
    )

    anomaly_reasons = Column(
        JSON,
        nullable=True,
    )

    ingestion = relationship(
        "Ingestion",
        back_populates="events",
    )