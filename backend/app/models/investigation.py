from datetime import datetime, timezone

from sqlalchemy import (
    Column,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
)

from app.core.database import Base


class InvestigationReport(Base):

    __tablename__ = "investigation_reports"

    id = Column(
        Integer,
        primary_key=True,
        index=True,
    )

    incident_id = Column(
        String,
        nullable=False,
        index=True,
    )

    created_at = Column(
        DateTime,
        default=datetime.utcnow,
        nullable=False,
    )

    triage = Column(
        JSON,
        nullable=False,
    )

    investigation = Column(
        JSON,
        nullable=False,
    )

    response = Column(
        JSON,
        nullable=False,
    )

    final_report = Column(
        JSON,
        nullable=False,
    )

class InvestigationRun(Base):
    __tablename__ = "investigation_runs"

    run_id = Column(String, primary_key=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"),
                         nullable=False, index=True)
    status = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                        nullable=False)
    completed_at = Column(DateTime(timezone=True))
    result = Column(JSON)

class AnalystReview(Base):
    __tablename__ = "analyst_review_entries"

    id = Column(Integer, primary_key=True)
    incident_id = Column(String, ForeignKey("incidents.incident_id", ondelete="CASCADE"),
                         nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc),
                        nullable=False)
    status = Column(String, nullable=False)
    note = Column(String(4000), nullable=False)


class EvaluationRun(Base):
    __tablename__ = "evaluation_runs"

    id = Column(Integer, primary_key=True)
    created_at = Column(DateTime(timezone=True), nullable=False)
    metrics = Column(JSON, nullable=False)
