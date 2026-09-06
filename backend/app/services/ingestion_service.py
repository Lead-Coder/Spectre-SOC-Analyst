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
    ]:

        try:

            # -------------------------
            # 1. NORMALIZE
            # -------------------------

            events = (
                self.normalizer.normalize(
                    raw_events,
                    source=source,
                )
            )

            # -------------------------
            # 2. ANOMALY DETECTION
            # -------------------------

            events = (
                self.anomaly_service.analyze(
                    events
                )
            )

            # -------------------------
            # 3. EVENT CORRELATION
            # -------------------------

            incidents = (
                self.correlator.create_incidents(
                    events
                )
            )

            # -------------------------
            # 4. CREATE INGESTION
            # -------------------------

            ingestion = (
                repository.create_ingestion(
                    db=db,
                    source=source,
                    input_type=input_type,
                    original_filename=(
                        original_filename
                    ),
                    event_count=len(events),
                )
            )

            # -------------------------
            # 5. SAVE EVENTS
            # -------------------------

            repository.save_events(
                db=db,
                ingestion_id=ingestion.id,
                events=events,
            )

            # -------------------------
            # 6. SAVE INCIDENTS
            # -------------------------

            repository.save_incidents(
                db=db,
                ingestion_id=ingestion.id,
                incidents=incidents,
            )

            # -------------------------
            # 7. COMMIT TRANSACTION
            # -------------------------

            db.commit()

            return (
                ingestion.id,
                events,
            )

        except Exception:

            db.rollback()

            raise


ingestion_service = IngestionService()