from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import (
    Column,
    DateTime,
    Integer,
    String,
)

from sqlalchemy.orm import relationship

from app.core.database import Base


class Ingestion(Base):

    __tablename__ = "ingestions"

    id = Column(
        String,
        primary_key=True,
        default=lambda: str(uuid4()),
    )

    source = Column(
        String,
        nullable=False,
    )

    input_type = Column(
        String,
        nullable=False,
    )

    original_filename = Column(
        String,
        nullable=True,
    )

    event_count = Column(
        Integer,
        default=0,
        nullable=False,
    )

    status = Column(
        String,
        default="processed",
        nullable=False,
    )

    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.now(
            timezone.utc
        ),
        nullable=False,
    )

    events = relationship(
        "SecurityEventModel",
        back_populates="ingestion",
        cascade="all, delete-orphan",
    )

    incidents = relationship(
        "IncidentModel",
        back_populates="ingestion",
        cascade="all, delete-orphan",
    )