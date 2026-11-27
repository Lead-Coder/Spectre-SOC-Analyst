import logging
from time import perf_counter
from uuid import UUID, uuid5

from sqlalchemy.orm import Session

from app.schemas.event import SecurityEvent

from app.services.anomaly_service import (
    AnomalyService,
)

from app.services.correlation_service import (
    EventCorrelator,
)

from app.services.normalization_service import (
    LogNormalizer,
)

from app.services.parser_service import (
    LogParser,
)

from app.repositories.investigation_repository import (
    repository,
)


logger = logging.getLogger(__name__)


class IngestionService:

    def __init__(self):

        self.parser = LogParser()

        self.normalizer = LogNormalizer()

        self.anomaly_service = (
            AnomalyService()
        )

        self.correlator = (
            EventCorrelator()
        )

    def process_file(
        self,
        db: Session,
        file_path: str,
        source: str,
        input_type: str,
        original_filename: str | None,
    ) -> tuple[
        str,
        list[SecurityEvent],
        dict[str, int],
    ]:

        raw_events = (
            self.parser.parse_file(
                file_path
            )
        )

        return self._process_events(
            db=db,
            raw_events=raw_events,
            source=source,
            input_type=input_type,
            original_filename=(
                original_filename
            ),
        )

    def process_text(
        self,
        db: Session,
        content: str,
        source: str = "manual_input",
    ) -> tuple[
        str,
        list[SecurityEvent],
        dict[str, int],
    ]:

        raw_events = (
            self.parser.parse_text_content(
                content
            )
        )

        return self._process_events(
            db=db,
            raw_events=raw_events,
            source=source,
            input_type="text",
            original_filename=None,
        )

    def _process_events(
        self,
        db: Session,
        raw_events: list[dict],
        source: str,
        input_type: str,
        original_filename: str | None,
    ) -> tuple[
        str,
        list[SecurityEvent],
        dict[str, int],
    ]:

        start = perf_counter()
        try:
            events = self.normalizer.normalize(raw_events, source=source)
            if not events:
                raise ValueError("No valid events.")

            ingestion = repository.create_ingestion(
                db, source, input_type, original_filename, event_count=len(events),
            )
            ingestion_id = ingestion.id
            namespace = UUID(ingestion_id)
            for event in events:
                event.event_id = str(uuid5(namespace, event.event_id))

            anomaly_start = perf_counter()
            events = self.anomaly_service.analyze(events)
            correlation_start = perf_counter()
            incidents = self.correlator.create_incidents(events)
            persistence_start = perf_counter()
            repository.save_events(db, ingestion_id, events)
            repository.save_incidents(db, ingestion_id, incidents)
            db.commit()

            rejected = sum(not record for record in raw_events)
            summary = {"total": len(raw_events), "parsed": len(events), "rejected": rejected,
                       "duplicates": len(raw_events) - len(events) - rejected}
            logger.info(
                "ingestion_complete ingestion_id=%s parsed=%d incidents=%d normalize_seconds=%.3f "
                "anomaly_seconds=%.3f correlation_seconds=%.3f total_seconds=%.3f",
                ingestion_id, len(events), len(incidents), anomaly_start - start,
                correlation_start - anomaly_start, persistence_start - correlation_start,
                perf_counter() - start,
            )
            return ingestion_id, events, summary
        except Exception:
            db.rollback()
            raise


ingestion_service = IngestionService()
